// Test double for an OPNsense firewall. Serves fixture data over HTTPS with a self-signed certificate,
// checks Basic auth (API key and secret), answers with the error shapes OPNsense 26.7 really returns,
// implements the write endpoints the adapter uses, and records every request for assertions.
import { randomUUID, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as https from 'node:https';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';

export const API_KEY = 'test-api-key-0123456789abcdef';
export const API_SECRET = 'test-api-secret-fedcba9876543210';

const cert = readFileSync(path.join(__dirname, 'fixtures', 'test-cert.pem'));
const key = readFileSync(path.join(__dirname, 'fixtures', 'test-key.pem'));

/** SHA-256 fingerprint of the mock's certificate, formatted like the adapter expects. */
export const CERT_FINGERPRINT = new X509Certificate(cert).fingerprint256;

export interface RecordedRequest {
    method: string;
    path: string;
    query: Record<string, string>;
    headers: Record<string, string | string[] | undefined>;
    body: unknown;
}

export interface Answer {
    status: number;
    body: unknown;
    raw?: boolean;
}

type Handler = (req: RecordedRequest) => Answer | undefined;

/** The real OPNsense error replies. */
export const ERR = {
    auth: { status: 401, body: { status: 401, message: 'Authentication Failed' } },
    forbidden: { status: 403, body: { status: 403, message: 'Forbidden' } },
    notFound: { status: 404, body: { errorMessage: 'Endpoint not found' } },
} satisfies Record<string, Answer>;

interface PingJob {
    id: string;
    hostname: string;
    description: string;
    status: string;
    send: number;
    received: number;
}

export class MockOpnSense {
    public readonly requests: RecordedRequest[] = [];
    /** GET data by path. */
    public data: Record<string, any> = {};
    /** Paths the API user may not use (HTTP 403). */
    public forbidden = new Set<string>();
    /** Overrides by "METHOD path"; checked before everything else except auth. */
    public handlers: Record<string, Handler> = {};
    /** Simulates something other than OPNsense answering (e.g. during a reboot behind a proxy): HTML for every path. */
    public apiGone = false;
    /** Hosts that answer presence pings. */
    public pingReplies = new Set<string>();
    /** Extra delay before every answer, to test timeouts. */
    public delayMs = 0;
    private readonly jobs: PingJob[] = [];
    private server?: https.Server;

    public async start(): Promise<number> {
        this.server = https.createServer({ cert, key }, (req, res) => {
            const chunks: Buffer[] = [];
            req.on('data', (c: Buffer) => chunks.push(c));
            req.on('end', () => {
                const url = new URL(req.url ?? '/', 'https://mock');
                const text = Buffer.concat(chunks).toString('utf8');
                let body: unknown;
                let badJson = false;
                try {
                    body = text ? JSON.parse(text) : undefined;
                } catch {
                    badJson = true;
                }
                const rec: RecordedRequest = {
                    method: req.method ?? 'GET',
                    path: url.pathname,
                    query: Object.fromEntries(url.searchParams),
                    headers: req.headers,
                    body,
                };
                this.requests.push(rec);
                const answer = (): void => {
                    // OPNsense parses the body of any request declaring JSON, also an empty GET body
                    const r =
                        badJson || (rec.method === 'GET' && /json/.test(String(req.headers['content-type'] ?? '')))
                            ? { status: 400, body: { status: 400, message: 'Invalid JSON syntax' } }
                            : this.answer(rec);
                    res.writeHead(r.status, { 'Content-Type': r.raw ? 'text/html' : 'application/json' });
                    res.end(r.raw ? String(r.body) : JSON.stringify(r.body));
                };
                if (this.delayMs) {
                    // test helper, not adapter code
                    globalThis.setTimeout(answer, this.delayMs);
                } else {
                    answer();
                }
            });
        });
        await new Promise<void>(resolve => this.server!.listen(0, '127.0.0.1', resolve));
        return (this.server.address() as AddressInfo).port;
    }

    public async stop(): Promise<void> {
        this.server?.closeAllConnections();
        await new Promise<void>(resolve => (this.server ? this.server.close(() => resolve()) : resolve()));
    }

    /** Requests that reached the API with a given method and path. */
    public calls(method: string, p: string): RecordedRequest[] {
        return this.requests.filter(r => r.method === method && r.path === p);
    }

    private answer(req: RecordedRequest): Answer {
        if (this.apiGone || !req.path.startsWith('/api/')) {
            // OPNsense answers paths outside the API with its HTML login page
            return { status: 200, body: '<html><body>OPNsense login</body></html>', raw: true };
        }
        const expected = `Basic ${Buffer.from(`${API_KEY}:${API_SECRET}`).toString('base64')}`;
        if (req.headers.authorization !== expected) {
            return ERR.auth;
        }
        const custom = this.handlers[`${req.method} ${req.path}`]?.(req);
        if (custom) {
            return custom;
        }
        if (this.forbidden.has(req.path)) {
            return ERR.forbidden;
        }
        if (req.method === 'POST') {
            return this.write(req) ?? ERR.notFound;
        }
        if (req.method !== 'GET') {
            return ERR.notFound;
        }
        const rule = /^\/api\/firewall\/filter\/get_rule\/([^/]+)$/.exec(req.path);
        if (rule) {
            const r = this.data['/api/firewall/filter/search_rule']?.rows?.find((x: any) => x.uuid === rule[1]);
            return ok(r ? { rule: { enabled: r.enabled } } : []);
        }
        if (req.path === '/api/diagnostics/ping/search_jobs') {
            return ok({ total: this.jobs.length, rowCount: this.jobs.length, current: 1, rows: this.jobs });
        }
        return req.path in this.data ? ok(this.data[req.path]) : ERR.notFound;
    }

    /** The write endpoints the adapter uses, with the replies OPNsense 26.7 gives. */
    private write(req: RecordedRequest): Answer | undefined {
        const p = req.path;
        const body = (req.body ?? {}) as Record<string, any>;
        let m: RegExpExecArray | null;
        if ((m = /^\/api\/core\/service\/(start|stop|restart)\/.+$/.exec(p))) {
            return ok({ result: 'ok' });
        }
        if ((m = /^\/api\/firewall\/filter\/toggle_rule\/([^/]+)\/([01])$/.exec(p))) {
            const rule = this.data['/api/firewall/filter/search_rule']?.rows?.find((r: any) => r.uuid === m![1]);
            if (!rule) {
                return ok({ result: 'failed' }); // what OPNsense 26.7 answers for an unknown UUID
            }
            rule.enabled = m[2];
            return ok({ result: m[2] === '1' ? 'Enabled' : 'Disabled', changed: true });
        }
        if (p === '/api/firewall/filter/apply') {
            return ok({ status: 'OK\n\n' });
        }
        if ((m = /^\/api\/diagnostics\/interface\/carp_status\/(enable|disable|maintenance)$/.exec(p))) {
            const carp = this.data['/api/diagnostics/interface/get_vip_status']?.carp;
            if (carp) {
                if (m[1] === 'maintenance') {
                    carp.maintenancemode = !carp.maintenancemode; // a toggle, like the real one
                } else {
                    carp.allow = m[1] === 'enable' ? '1' : '0';
                }
            }
            return ok({ status: 'ok' });
        }
        if (p === '/api/core/system/reboot' || p === '/api/core/system/halt') {
            return ok({ status: 'ok' });
        }
        if (p === '/api/core/firmware/check') {
            return ok({ status: 'ok', msg_uuid: randomUUID() });
        }
        if (p === '/api/wol/wol/set') {
            const mac = String(body.wake?.mac ?? '');
            // a validation failure gives an empty array, not an error
            return ok(/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(mac) ? { status: 'OK' } : []);
        }
        if ((m = /^\/api\/firewall\/alias_util\/list\/([^/]+)$/.exec(p))) {
            // a POST may carry rowCount; -1 asks for every row
            return p in this.data ? ok(this.data[p]) : ERR.notFound;
        }
        if ((m = /^\/api\/firewall\/alias_util\/(add|delete)\/([^/]+)$/.exec(p))) {
            const list = this.data[`/api/firewall/alias_util/list/${m[2]}`];
            if (!list) {
                return ok({ status: 'failed', status_msg: `nonexistent alias ${m[2]}` });
            }
            const address = String(body.address ?? '');
            if (!/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(address)) {
                return ok({ status: 'not_an_address' });
            }
            list.rows = list.rows.filter((r: { ip: string }) => r.ip !== address);
            if (m[1] === 'add') {
                list.rows.push({ ip: address });
            }
            list.total = list.rowCount = list.rows.length;
            return ok({ status: 'done' });
        }
        if (p === '/api/diagnostics/ping/set') {
            const s = body.ping?.settings ?? {};
            const id = randomUUID();
            this.jobs.push({
                id,
                hostname: String(s.hostname ?? ''),
                description: String(s.description ?? ''),
                status: 'stopped',
                send: 0,
                received: 0,
            });
            return ok({ result: 'saved', uuid: id });
        }
        if ((m = /^\/api\/diagnostics\/ping\/(start|remove)\/([^/]+)$/.exec(p))) {
            const i = this.jobs.findIndex(j => j.id === m![2]);
            if (i < 0) {
                return ok({ result: 'failed' });
            }
            if (m[1] === 'remove') {
                this.jobs.splice(i, 1);
                return ok({ result: 'deleted' });
            }
            const job = this.jobs[i];
            job.status = 'running';
            job.send = 3;
            job.received = this.pingReplies.has(job.hostname) ? 3 : 0;
            return ok({ status: 'ok' });
        }
        return undefined;
    }

    /** Ping jobs currently on the firewall. */
    public get pingJobs(): readonly PingJob[] {
        return this.jobs;
    }
}

function ok(body: unknown): Answer {
    return { status: 200, body };
}
