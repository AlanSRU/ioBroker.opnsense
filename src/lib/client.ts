import { createHash } from 'node:crypto';
import * as http from 'node:http';
import * as https from 'node:https';
import { isIP } from 'node:net';
import * as tls from 'node:tls';
import type { Duplex } from 'node:stream';

/** How the server certificate is checked. */
export type TlsMode = 'verify' | 'fingerprint' | 'insecure';

/** Connection settings for {@link OpnSenseClient}. */
export interface ClientOptions {
    host: string;
    port: number;
    protocol: 'https' | 'http';
    tlsMode: TlsMode;
    /** SHA-256 fingerprint of the server certificate, used when tlsMode is 'fingerprint'. */
    fingerprint: string;
    /** API key and secret of an OPNsense user (System > Access > Users > API keys). */
    apiKey: string;
    apiSecret: string;
    /** Per-request timeout in milliseconds. */
    timeoutMs: number;
}

/**
 * Category of a failed request. The adapter reacts differently to each:
 * connection-level kinds count against `info.connection`, endpoint-level kinds disable one feature.
 */
export type ApiErrorKind =
    | 'network' // DNS, refused, reset, unreachable
    | 'timeout'
    | 'tls' // certificate rejected or fingerprint mismatch
    | 'auth' // 401: wrong key or secret
    | 'forbidden' // 403: the API user lacks the privilege for this endpoint
    | 'notFound' // 404: endpoint does not exist (older version, plugin not installed)
    | 'noApi' // a non-JSON answer: something other than the OPNsense API is listening
    | 'validation' // other 4xx, or a write the firewall refused ({"result":"failed"})
    | 'server'; // 5xx or unparseable reply

/** A failed API call, classified by {@link ApiErrorKind}. */
export class ApiError extends Error {
    /**
     * @param kind - failure category
     * @param message - human-readable reason
     * @param status - HTTP status, when there was a response
     */
    public constructor(
        public readonly kind: ApiErrorKind,
        message: string,
        public readonly status?: number,
    ) {
        super(message);
        this.name = 'ApiError';
    }

    /** True for failures that mean the firewall as a whole is unreachable or unusable. */
    public get isConnectionLevel(): boolean {
        return (
            this.kind === 'network' ||
            this.kind === 'timeout' ||
            this.kind === 'tls' ||
            this.kind === 'auth' ||
            this.kind === 'noApi'
        );
    }
}

export type Query = Record<string, string | number | boolean>;

/** Normalises a fingerprint to upper-case hex pairs separated by colons. */
export function normalizeFingerprint(fp: string): string {
    const hex = fp.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
    return hex.match(/.{1,2}/g)?.join(':') ?? '';
}

/** SHA-256 fingerprint of a DER certificate, in the same format as {@link normalizeFingerprint}. */
export function certFingerprint(raw: Buffer): string {
    return normalizeFingerprint(createHash('sha256').update(raw).digest('hex'));
}

/**
 * HTTPS agent that pins the server certificate by its SHA-256 fingerprint.
 *
 * The socket is handed to the HTTP layer only after the fingerprint matched, so no request
 * (and no credential header) is ever written to a server that failed the check. Chain and
 * hostname validation are replaced by the pin, which is what makes OPNsense's self-signed
 * certificate usable without turning verification off.
 */
class PinnedAgent extends https.Agent {
    public constructor(
        private readonly expected: string,
        private readonly timeoutMs: number,
    ) {
        super({ keepAlive: true, maxSockets: 2 });
    }

    // Asynchronous form of createConnection: returning undefined makes the agent wait for the callback.
    public createConnection(
        options: tls.ConnectionOptions,
        callback: (err: Error | null, socket?: Duplex) => void,
    ): Duplex | undefined {
        // rejectUnauthorized is false only so the handshake can complete with a self-signed certificate.
        // The connection is accepted only if the certificate's SHA-256 fingerprint matches the pin exactly,
        // and no request byte (no credential) is written before that check: the HTTP layer gets the socket
        // from the callback below, after the comparison.
        const socket = tls.connect({ ...options, rejectUnauthorized: false });
        const onError = (err: Error): void => callback(err);
        socket.once('error', onError);
        // The request has no socket until the callback runs, so its own timeout cannot fire while
        // connecting: a connect or handshake that gets no answer is limited here instead.
        socket.setTimeout(this.timeoutMs, () =>
            socket.destroy(new ApiError('timeout', `No TLS handshake within ${this.timeoutMs} ms`)),
        );
        socket.once('secureConnect', () => {
            socket.removeListener('error', onError);
            socket.setTimeout(0);
            socket.removeAllListeners('timeout');
            const actual = certFingerprint(socket.getPeerCertificate().raw);
            if (actual !== this.expected) {
                socket.destroy();
                callback(
                    new ApiError(
                        'tls',
                        `Certificate fingerprint mismatch: the firewall presented ${actual}, the configuration expects ${this.expected}`,
                    ),
                );
                return;
            }
            callback(null, socket);
        });
        return undefined;
    }
}

/** Largest reply the client reads; a bigger one is cut off rather than held in memory. */
export const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

/** Minimal client for the OPNsense API (https://docs.opnsense.org/development/api.html). */
export class OpnSenseClient {
    private readonly agent: http.Agent;
    private closed = false;

    /** @param opts - connection settings */
    public constructor(private readonly opts: ClientOptions) {
        if (opts.protocol === 'http') {
            this.agent = new http.Agent({ keepAlive: true, maxSockets: 2 });
        } else if (opts.tlsMode === 'fingerprint') {
            this.agent = new PinnedAgent(normalizeFingerprint(opts.fingerprint), opts.timeoutMs);
        } else {
            this.agent = new https.Agent({
                keepAlive: true,
                maxSockets: 2,
                // Only when the user explicitly picked "do not verify" in the instance settings.
                rejectUnauthorized: opts.tlsMode !== 'insecure',
            });
        }
    }

    /** GET a resource; resolves the parsed JSON body. */
    public get<T>(path: string, query?: Query): Promise<T> {
        return this.request<T>('GET', path, query);
    }

    /**
     * POST a JSON body; resolves the parsed JSON body. OPNsense reports many refused writes with
     * HTTP 200 and `{"result": "failed"}`; those reject with a 'validation' error.
     */
    public post<T>(path: string, body: unknown = {}): Promise<T> {
        return this.request<T>('POST', path, undefined, body);
    }

    /** Closes kept-alive sockets. Further requests fail. */
    public close(): void {
        this.closed = true;
        this.agent.destroy();
    }

    private request<T>(method: string, path: string, query?: Query, body?: unknown): Promise<T> {
        if (this.closed) {
            return Promise.reject(new ApiError('network', 'Client closed'));
        }
        const qs = query
            ? `?${new URLSearchParams(Object.entries(query).map(([k, v]): [string, string] => [k, String(v)])).toString()}`
            : '';
        const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
        const token = Buffer.from(`${this.opts.apiKey}:${this.opts.apiSecret}`).toString('base64');
        const headers: http.OutgoingHttpHeaders = { Accept: 'application/json', Authorization: `Basic ${token}` };
        // A GET must not carry a JSON content type: OPNsense then tries to parse the empty body (HTTP 400).
        if (payload) {
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = payload.length;
        }

        const transport = this.opts.protocol === 'http' ? http : https;
        return new Promise<T>((resolve, reject) => {
            const req = transport.request(
                {
                    host: this.opts.host,
                    port: this.opts.port,
                    method,
                    path: `${path}${qs}`,
                    headers,
                    agent: this.agent,
                    timeout: this.opts.timeoutMs,
                    signal: AbortSignal.timeout(this.opts.timeoutMs),
                },
                res => {
                    const chunks: Buffer[] = [];
                    let size = 0;
                    res.on('data', (c: Buffer) => {
                        size += c.length;
                        if (size > MAX_RESPONSE_BYTES) {
                            res.destroy(
                                new ApiError('server', `Reply larger than ${MAX_RESPONSE_BYTES / 1048576} MiB`),
                            );
                            return;
                        }
                        chunks.push(c);
                    });
                    res.on('error', err => reject(classifyNetworkError(err)));
                    res.on('end', () => {
                        try {
                            const data = parseResponse<T>(res.statusCode ?? 0, Buffer.concat(chunks).toString('utf8'));
                            if (method !== 'GET') {
                                checkWriteResult(data);
                            }
                            resolve(data);
                        } catch (err) {
                            reject(err instanceof Error ? err : new Error(String(err)));
                        }
                    });
                },
            );
            req.on('timeout', () => req.destroy(new ApiError('timeout', `No answer within ${this.opts.timeoutMs} ms`)));
            req.on('error', err => reject(classifyNetworkError(err)));
            if (payload) {
                req.write(payload);
            }
            req.end();
        });
    }
}

/** Turns a raw response into data or an {@link ApiError}. Exported for unit tests. */
export function parseResponse<T>(status: number, text: string): T {
    let parsed: unknown;
    let isJson = false;
    try {
        parsed = JSON.parse(text);
        isJson = true;
    } catch {
        // not JSON: handled below
    }

    if (!isJson) {
        // OPNsense answers paths outside the API with its HTML login page, so a non-JSON reply means
        // something other than the OPNsense API is listening (wrong address or port, a proxy).
        if (status === 401 || status === 403) {
            return fail('auth', status, 'Authentication rejected');
        }
        if (status >= 500) {
            return fail('server', status, `Server error (HTTP ${status})`);
        }
        throw new ApiError(
            'noApi',
            `No OPNsense API answer (HTTP ${status}). Check the address and port of the OPNsense web interface.`,
            status,
        );
    }

    if (status >= 200 && status < 300) {
        return parsed as T;
    }
    const obj = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>;
    const msg =
        (typeof obj.message === 'string' && obj.message) ||
        (typeof obj.errorMessage === 'string' && obj.errorMessage) ||
        `HTTP ${status}`;
    switch (status) {
        case 401:
            return fail('auth', status, msg);
        case 403:
            return fail('forbidden', status, msg);
        case 404:
            return fail('notFound', status, msg);
        default:
            return fail(status >= 500 ? 'server' : 'validation', status, msg);
    }
}

/** Rejects the `{"result": "failed"}` / `{"status": "failed"}` answers OPNsense gives to refused writes. */
export function checkWriteResult(data: unknown): void {
    if (!data || typeof data !== 'object') {
        return;
    }
    const d = data as Record<string, unknown>;
    if (d.result === 'failed' || d.status === 'failed' || d.status === 'not_an_address') {
        const details =
            d.validations && typeof d.validations === 'object'
                ? Object.entries(d.validations as Record<string, unknown>)
                      .map(([k, v]) => `${k}: ${String(v)}`)
                      .join('; ')
                : typeof d.status_msg === 'string'
                  ? d.status_msg
                  : typeof d.message === 'string'
                    ? d.message
                    : String(d.status ?? d.result);
        throw new ApiError('validation', `The firewall refused the change (${details})`, 200);
    }
}

function fail(kind: ApiErrorKind, status: number, message: string): never {
    throw new ApiError(kind, message, status);
}

function classifyNetworkError(err: Error): ApiError {
    if (err instanceof ApiError) {
        return err;
    }
    // AbortSignal.timeout rejects with a TimeoutError/AbortError
    if (err.name === 'TimeoutError' || err.name === 'AbortError') {
        return new ApiError('timeout', 'Request timed out');
    }
    const code = (err as NodeJS.ErrnoException).code ?? '';
    if (/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS/i.test(code) || /certificate/i.test(err.message)) {
        return new ApiError(
            'tls',
            `TLS check failed (${code || err.message}). For a self-signed certificate use the fingerprint option.`,
        );
    }
    return new ApiError('network', `${code ? `${code}: ` : ''}${err.message}`);
}

/**
 * Connects once and returns the SHA-256 fingerprint of the certificate the server presents,
 * without sending any request. Used by the "read fingerprint" button in the instance settings.
 */
export function fetchFingerprint(host: string, port: number, timeoutMs: number): Promise<string> {
    return new Promise((resolve, reject) => {
        const socket = tls.connect({
            host,
            port,
            servername: isIP(host) ? undefined : host,
            // Nothing is ever sent on this socket: it only reads the certificate so the user can compare and pin it.
            // Verification cannot be on here, because reading an untrusted (self-signed) certificate is the purpose.
            rejectUnauthorized: false,
        });
        socket.setTimeout(timeoutMs, () => socket.destroy(new Error(`No TLS handshake within ${timeoutMs} ms`)));
        socket.once('secureConnect', () => {
            const fp = certFingerprint(socket.getPeerCertificate().raw);
            socket.end();
            resolve(fp);
        });
        socket.once('error', reject);
    });
}
