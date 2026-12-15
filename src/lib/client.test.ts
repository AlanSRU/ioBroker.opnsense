import * as net from 'node:net';
import { expect } from 'chai';
import { API_KEY, API_SECRET, CERT_FINGERPRINT, MockOpnSense } from '../../test/mock-opnsense';
import {
    ApiError,
    checkWriteResult,
    type ClientOptions,
    fetchFingerprint,
    MAX_RESPONSE_BYTES,
    normalizeFingerprint,
    OpnSenseClient,
    parseResponse,
} from './client';

const TIME = '/api/diagnostics/system/system_time';

describe('OpnSenseClient', () => {
    const mock = new MockOpnSense();
    let port = 0;
    const clients: OpnSenseClient[] = [];

    const make = (o: Partial<ClientOptions> = {}): OpnSenseClient => {
        const c = new OpnSenseClient({
            host: '127.0.0.1',
            port,
            protocol: 'https',
            tlsMode: 'fingerprint',
            fingerprint: CERT_FINGERPRINT,
            apiKey: API_KEY,
            apiSecret: API_SECRET,
            timeoutMs: 2000,
            ...o,
        });
        clients.push(c);
        return c;
    };
    const failure = (p: Promise<unknown>): Promise<ApiError> =>
        p.then(
            () => {
                throw new Error('expected a failure');
            },
            (e: unknown) => {
                expect(e).to.be.instanceOf(ApiError);
                return e as ApiError;
            },
        );

    before(async () => {
        port = await mock.start();
        mock.data[TIME] = { uptime: '00:04:55', loadavg: '0.30, 0.25, 0.12' };
        mock.data['/api/firewall/alias_util/list/iob_blocked'] = { total: 1, rowCount: 1, rows: [{ ip: '10.0.0.1' }] };
    });
    afterEach(() => {
        mock.requests.length = 0;
        mock.delayMs = 0;
        mock.handlers = {};
        mock.forbidden.clear();
        clients.splice(0).forEach(c => c.close());
    });
    after(() => mock.stop());

    it('returns the plain JSON reply and sends Basic auth with key and secret', async () => {
        const v = await make().get<{ uptime: string }>(TIME);
        expect(v.uptime).to.equal('00:04:55');
        expect(mock.requests[0].headers.authorization).to.equal(
            `Basic ${Buffer.from(`${API_KEY}:${API_SECRET}`).toString('base64')}`,
        );
    });

    it('cuts off a reply larger than the limit instead of holding it in memory', async () => {
        mock.handlers[`GET ${TIME}`] = () => ({ status: 200, body: 'x'.repeat(MAX_RESPONSE_BYTES + 1), raw: true });
        const err = await failure(make().get(TIME));
        expect(err.kind).to.equal('server');
        expect(err.message).to.match(/larger than/);
    });

    it('sends no Content-Type on a GET (OPNsense would answer 400)', async () => {
        await make().get(TIME);
        expect(mock.requests[0].headers['content-type']).to.equal(undefined);
    });

    it('passes query parameters', async () => {
        await make().get(TIME, { a: 1, b: 'x y' });
        expect(mock.requests[0].query).to.deep.equal({ a: '1', b: 'x y' });
    });

    it('accepts a pinned self-signed certificate in any spelling', async () => {
        await make({ fingerprint: CERT_FINGERPRINT.replace(/:/g, '').toLowerCase() }).get(TIME);
    });

    it('refuses a fingerprint mismatch before sending anything', async () => {
        const err = await failure(make({ fingerprint: normalizeFingerprint('00'.repeat(32)) }).get(TIME));
        expect(err.kind).to.equal('tls');
        expect(mock.requests).to.have.length(0);
    });

    it('rejects a self-signed certificate in verify mode', async () => {
        const err = await failure(make({ tlsMode: 'verify' }).get(TIME));
        expect(err.kind).to.equal('tls');
        expect(mock.requests).to.have.length(0);
    });

    it('works without verification only when asked to', async () => {
        await make({ tlsMode: 'insecure' }).get(TIME);
    });

    it('classifies a wrong secret as auth (connection level)', async () => {
        const err = await failure(make({ apiSecret: 'nope' }).get(TIME));
        expect(err.kind).to.equal('auth');
        expect(err.status).to.equal(401);
        expect(err.isConnectionLevel).to.equal(true);
    });

    it('classifies a missing privilege as forbidden (endpoint level)', async () => {
        mock.forbidden.add(TIME);
        const err = await failure(make().get(TIME));
        expect(err.kind).to.equal('forbidden');
        expect(err.isConnectionLevel).to.equal(false);
    });

    it('classifies an unknown endpoint or missing plugin as notFound', async () => {
        const err = await failure(make().get('/api/wol/wol/get'));
        expect(err.kind).to.equal('notFound');
        expect(err.message).to.equal('Endpoint not found');
    });

    it('classifies the HTML login page as noApi', async () => {
        const err = await failure(make().get('/ui/core/dashboard'));
        expect(err.kind).to.equal('noApi');
        expect(err.isConnectionLevel).to.equal(true);
    });

    it('times out', async () => {
        mock.delayMs = 500;
        const err = await failure(make({ timeoutMs: 100 }).get(TIME));
        expect(err.kind).to.equal('timeout');
    });

    it('times out when the TLS handshake gets no answer (fingerprint mode)', async () => {
        // Accepts TCP but never answers the ClientHello.
        const sockets: net.Socket[] = [];
        const silent = net.createServer(s => sockets.push(s));
        await new Promise<void>(r => silent.listen(0, '127.0.0.1', r));
        try {
            const silentPort = (silent.address() as net.AddressInfo).port;
            const started = Date.now();
            const err = await failure(make({ port: silentPort, timeoutMs: 200 }).get(TIME));
            expect(err.kind).to.equal('timeout');
            expect(Date.now() - started).to.be.below(2000);
        } finally {
            sockets.forEach(s => s.destroy());
            await new Promise(r => silent.close(r));
        }
    });

    it('reports a connection refusal as network', async () => {
        const err = await failure(make({ port: 1 }).get(TIME));
        expect(err.kind).to.equal('network');
    });

    it('fails after close', async () => {
        const c = make();
        c.close();
        expect((await failure(c.get(TIME))).kind).to.equal('network');
    });

    it('sends JSON bodies on POST', async () => {
        const r = await make().post<{ status: string }>('/api/firewall/alias_util/add/iob_blocked', {
            address: '10.0.0.2',
        });
        expect(r.status).to.equal('done');
        expect(mock.requests[0].headers['content-type']).to.equal('application/json');
        expect(mock.requests[0].body).to.deep.equal({ address: '10.0.0.2' });
    });

    it('turns a refused write (HTTP 200) into a validation error', async () => {
        const bad = await failure(
            make().post('/api/firewall/alias_util/add/iob_blocked', { address: 'not an address' }),
        );
        expect(bad.kind).to.equal('validation');
        const missing = await failure(make().post('/api/firewall/alias_util/add/nosuch', { address: '10.0.0.3' }));
        expect(missing.message).to.contain('nonexistent alias nosuch');
    });

    it('reads the certificate fingerprint', async () => {
        expect(await fetchFingerprint('127.0.0.1', port, 2000)).to.equal(CERT_FINGERPRINT);
    });
});

describe('parseResponse', () => {
    it('maps status codes and the OPNsense error bodies to kinds', () => {
        const cases: Array<[number, unknown, string]> = [
            [401, { status: 401, message: 'Authentication Failed' }, 'auth'],
            [403, { status: 403, message: 'Forbidden' }, 'forbidden'],
            [404, { errorMessage: 'Endpoint not found' }, 'notFound'],
            [400, { status: 400, message: 'Invalid JSON syntax' }, 'validation'],
            [500, { message: 'oops' }, 'server'],
        ];
        for (const [code, body, kind] of cases) {
            expect(() => parseResponse(code, JSON.stringify(body)))
                .to.throw(ApiError)
                .with.property('kind', kind);
        }
    });

    it('treats a non-JSON answer as something other than the API', () => {
        expect(() => parseResponse(200, '<html>login</html>'))
            .to.throw(ApiError)
            .with.property('kind', 'noApi');
        expect(() => parseResponse(302, ''))
            .to.throw(ApiError)
            .with.property('kind', 'noApi');
        expect(() => parseResponse(502, '<html>Bad Gateway</html>'))
            .to.throw(ApiError)
            .with.property('kind', 'server');
        expect(() => parseResponse(401, 'Unauthorized'))
            .to.throw(ApiError)
            .with.property('kind', 'auth');
    });

    it('returns the parsed body on success, arrays included', () => {
        expect(parseResponse(200, '{"a":1}')).to.deep.equal({ a: 1 });
        expect(parseResponse(200, '[]')).to.deep.equal([]);
    });
});

describe('checkWriteResult', () => {
    it('passes successful replies', () => {
        for (const r of [{ result: 'saved' }, { status: 'ok' }, { status: 'done' }, [], null, 'x']) {
            expect(() => checkWriteResult(r)).to.not.throw();
        }
    });

    it('rejects failed writes and lists validation messages', () => {
        expect(() => checkWriteResult({ result: 'failed', validations: { 'rule.interface': 'Required' } }))
            .to.throw(ApiError)
            .with.property('message')
            .that.contains('rule.interface: Required');
        expect(() => checkWriteResult({ status: 'not_an_address' })).to.throw(ApiError);
        expect(() => checkWriteResult({ status: 'failed', status_msg: 'nonexistent alias x' }))
            .to.throw(ApiError)
            .with.property('message')
            .that.contains('nonexistent alias x');
    });
});
