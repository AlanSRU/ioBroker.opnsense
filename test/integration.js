const path = require('path');
const { tests } = require('@iobroker/testing');
const { expect } = require('chai');

// The mock firewall is written in TypeScript and shared with the unit tests
process.env.TS_NODE_PROJECT = path.join(__dirname, '..', 'tsconfig.json');
process.env.TS_NODE_TRANSPILE_ONLY = 'TRUE';
require('ts-node/register');
const { MockOpnSense, API_KEY, API_SECRET, CERT_FINGERPRINT } = require('./mock-opnsense.ts');
const { fixtureData } = require('./fixtures/data.ts');

const PROBE = '/api/diagnostics/system/system_time';
const RULE = '39a2eb3c-ce3f-4d0c-9280-e827e8b940d3';
const RULE_KEY = RULE.replace(/-/g, '');

/** Waits until `check` returns a truthy value or the time is up. */
async function waitFor(check, timeoutMs = 20000) {
    const end = Date.now() + timeoutMs;
    for (;;) {
        const v = await check();
        if (v) {
            return v;
        }
        if (Date.now() > end) {
            throw new Error('timed out');
        }
        await new Promise(r => setTimeout(r, 250));
    }
}

// Run integration tests - See https://github.com/ioBroker/testing for a detailed explanation and further options
tests.integration(path.join(__dirname, '..'), {
    // The harness defaults to the "dev" js-controller. Since the 8.0 betas (2026-11-28) its setup no longer
    // creates iobroker-data/iobroker.json and every run fails in prepareTests. Test against the stable release
    // until @iobroker/testing supports 8.x, then remove this line.
    controllerVersion: 'latest',
    defineAdditionalTests({ suite }) {
        suite('against a mock OPNsense', getHarness => {
            const mock = new MockOpnSense();
            let harness;
            const valueOf = async id => (await harness.states.getStateAsync(id))?.val;
            const until = (id, expected, ms) => waitFor(async () => (await valueOf(id)) === expected, ms);
            const send = (command, message) => new Promise(resolve => harness.sendTo('opnsense.0', command, message, resolve));

            before(async function () {
                this.timeout(60000);
                const port = await mock.start();
                mock.data = fixtureData();
                harness = getHarness();
                await harness.changeAdapterConfig('opnsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: CERT_FINGERPRINT,
                        apiKey: API_KEY,
                        apiSecret: API_SECRET,
                        intervalFast: 5,
                        intervalStatus: 10,
                        intervalNetwork: 15,
                        enableFirewallRules: true,
                        allowRuleSwitching: true,
                        allowAliasChanges: true,
                        allowServiceControl: true,
                        enableAliases: true,
                        presenceDevices: [{ enabled: true, name: 'Phone', mac: 'aa:bb:cc:00:00:01', interface: '' }],
                    },
                });
                await harness.startAdapterAndWait(true);
            });

            after(() => mock.stop());

            it('connects and fills the object tree', async function () {
                this.timeout(30000);
                await until('opnsense.0.info.connection', true);
                // A new state first holds its default (false / ''), so wait for the polled value, not for the state.
                await until('opnsense.0.system.version', '26.7.10p1');
                await until('opnsense.0.devices.aa_bb_cc_00_00_01.present', true);
                await until('opnsense.0.interfaces.wan.up', true);
                await until('opnsense.0.vpn.wireguard.wglab.connectedPeers', 1);
                // the rule switch is false both as default and as polled value: wait for its description first
                await until(`opnsense.0.firewall.rules.${RULE_KEY}.description`, 'Block kids tablet [iob]');
                expect(await valueOf(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`)).to.equal(false);
                // the firewall had never checked for updates, so the adapter asked it to
                expect(mock.calls('POST', '/api/core/firmware/check')).to.have.length(1);
                // GETs must not declare a JSON body
                expect(mock.requests.filter(r => r.method === 'GET' && r.headers['content-type'])).to.deep.equal([]);
            });

            it('restarts a service by its OPNsense id', async function () {
                this.timeout(20000);
                await waitFor(() => harness.objects.getObjectAsync('opnsense.0.services.dpinger_WAN_DHCP.restart'));
                await harness.states.setStateAsync('opnsense.0.services.dpinger_WAN_DHCP.restart', { val: true, ack: false });
                await waitFor(() => mock.calls('POST', '/api/core/service/restart/dpinger/WAN_DHCP')[0]);
            });

            it('ignores false written to a button', async function () {
                this.timeout(20000);
                await harness.states.setStateAsync('opnsense.0.services.dpinger_WAN_DHCP.stop', { val: false, ack: false });
                await new Promise(r => setTimeout(r, 1500));
                expect(mock.calls('POST', '/api/core/service/stop/dpinger/WAN_DHCP')).to.have.length(0);
            });

            it('switches a firewall rule by UUID and applies', async function () {
                this.timeout(20000);
                await harness.states.setStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`, { val: true, ack: false });
                await waitFor(() => mock.calls('POST', `/api/firewall/filter/toggle_rule/${RULE}/1`)[0]);
                await waitFor(() => mock.calls('POST', '/api/firewall/filter/apply')[0]);
                const st = await waitFor(async () => {
                    const s = await harness.states.getStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`);
                    return s && s.ack ? s : undefined;
                });
                expect(st.val).to.equal(true);
            });

            it('puts the switch back when the rule did not change on the firewall', async function () {
                this.timeout(20000);
                const toggle = `POST /api/firewall/filter/toggle_rule/${RULE}/0`;
                // answers success but leaves the rule as it was
                mock.handlers[toggle] = () => ({ status: 200, body: { result: 'Disabled', changed: true } });
                try {
                    await harness.states.setStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`, { val: false, ack: false });
                    await waitFor(() => mock.calls('GET', `/api/firewall/filter/get_rule/${RULE}`)[0]);
                    const st = await waitFor(async () => {
                        const s = await harness.states.getStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`);
                        return s && s.ack ? s : undefined;
                    });
                    expect(st.val).to.equal(true);
                } finally {
                    delete mock.handlers[toggle];
                }
            });

            it('sets CARP maintenance mode only when it differs (the API toggles)', async function () {
                this.timeout(20000);
                await harness.states.setStateAsync('opnsense.0.carp.maintenanceMode', { val: true, ack: false });
                await waitFor(() => mock.calls('POST', '/api/diagnostics/interface/carp_status/maintenance')[0]);
                await until('opnsense.0.carp.maintenanceMode', true);
                await harness.states.setStateAsync('opnsense.0.carp.maintenanceMode', { val: true, ack: false });
                await new Promise(r => setTimeout(r, 1500));
                expect(mock.calls('POST', '/api/diagnostics/interface/carp_status/maintenance')).to.have.length(1);
            });

            it('answers sendTo commands', async function () {
                this.timeout(20000);
                expect(await send('wakeOnLan', { mac: 'AA:BB:CC:00:00:01' })).to.deep.equal({ result: 'ok' });
                expect(mock.calls('POST', '/api/wol/wol/set')[0].body).to.deep.equal({
                    wake: { interface: 'lan', mac: 'aa:bb:cc:00:00:01' },
                });

                const added = await send('aliasAddEntry', { alias: 'iob_blocked', entry: '10.41.0.52' });
                expect(added).to.deep.equal({
                    result: { name: 'iob_blocked', entries: ['10.41.0.50', '10.41.0.51', '10.41.0.52'] },
                });
                // adding an entry twice does not call the firewall again
                await send('aliasAddEntry', { alias: 'iob_blocked', entry: '10.41.0.52' });
                expect(mock.calls('POST', '/api/firewall/alias_util/add/iob_blocked')).to.have.length(1);
                // the alias table is read with POST and rowCount -1: a GET would stop at 9999 rows
                expect(mock.calls('POST', '/api/firewall/alias_util/list/iob_blocked')[0].body).to.deep.equal({ rowCount: -1 });
                const bad = await send('aliasAddEntry', { alias: 'iob_blocked', entry: 'nonsense' });
                expect(bad).to.have.property('error');
                const removed = await send('aliasRemoveEntry', { alias: 'iob_blocked', entry: '10.41.0.52' });
                expect(removed.result.entries).to.deep.equal(['10.41.0.50', '10.41.0.51']);

                const hosts = await send('getHosts', {});
                expect(hosts.result.map(h => h.mac)).to.include('aa:bb:cc:00:00:01');

                // a rule the adapter does not list (here a legacy one) cannot be switched
                const unlisted = await send('setRuleEnabled', { uuid: '02f4bab031b57d1e30553ce08e0ec131', enabled: false });
                expect(unlisted.error).to.match(/Rule not known/);
                expect(mock.calls('POST', '/api/firewall/filter/toggle_rule/02f4bab031b57d1e30553ce08e0ec131/0')).to.have.length(0);

                const unknown = await send('nope', {});
                expect(unknown).to.have.property('error');
            });

            it('retries an endpoint on the next poll after a transient server error', async function () {
                this.timeout(30000);
                const gw = '/api/routes/gateway/status';
                mock.handlers[`GET ${gw}`] = () => ({ status: 502, body: '<html>Bad Gateway</html>', raw: true });
                const failedAt = mock.calls('GET', gw).length;
                await waitFor(() => mock.calls('GET', gw).length > failedAt);
                delete mock.handlers[`GET ${gw}`];
                mock.data[gw].items.find(g => g.name === 'WAN_DHCP').delay = '9.5 ms';
                await until('opnsense.0.gateways.WAN_DHCP.latency', 9.5, 25000);
                expect(await valueOf('opnsense.0.info.connection')).to.equal(true);
            });

            it('reports the connection down while the status endpoint is refused, and recovers', async function () {
                this.timeout(60000);
                mock.forbidden.add(PROBE);
                await until('opnsense.0.info.connection', false, 45000);
                // the rest of the status tier keeps being polled
                const before = mock.calls('GET', '/api/core/service/search').length;
                await waitFor(() => mock.calls('GET', '/api/core/service/search').length > before, 25000);
                mock.forbidden.delete(PROBE);
                await until('opnsense.0.info.connection', true, 25000);
            });

            it('turns info.connection off when the firewall goes away', async function () {
                this.timeout(60000);
                await mock.stop();
                await until('opnsense.0.info.connection', false, 55000);
            });
        });

        suite('with a wrong certificate fingerprint', getHarness => {
            const mock = new MockOpnSense();

            it('never reports the connection as up', async function () {
                this.timeout(30000);
                mock.data = fixtureData();
                const port = await mock.start();
                const harness = getHarness();
                await harness.changeAdapterConfig('opnsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: 'AA'.repeat(32),
                        apiKey: API_KEY,
                        apiSecret: API_SECRET,
                    },
                });
                await harness.startAdapterAndWait();
                // the first failures stay below the offline threshold; they must not count as a connection
                const end = Date.now() + 8000;
                while (Date.now() < end) {
                    const st = await harness.states.getStateAsync('opnsense.0.info.connection');
                    expect(st?.val, 'info.connection').to.not.equal(true);
                    await new Promise(r => setTimeout(r, 100));
                }
                expect(mock.requests).to.be.empty;
            });

            after(() => mock.stop());
        });

        suite('with features switched off', getHarness => {
            const mock = new MockOpnSense();
            let harness;
            const exists = async id => !!(await harness.objects.getObjectAsync(`opnsense.0.${id}`));
            const send = (command, message) => new Promise(resolve => harness.sendTo('opnsense.0', command, message, resolve));
            const make = (id, type, common = {}) =>
                harness.objects.setObjectAsync(`opnsense.0.${id}`, {
                    type,
                    common: {
                        name: id,
                        ...(type === 'state' ? { type: 'boolean', role: 'indicator', read: true, write: false } : {}),
                        ...common,
                    },
                    native: {},
                });

            before(async function () {
                this.timeout(60000);
                const port = await mock.start();
                mock.data = fixtureData();
                harness = getHarness();
                // objects as a run with every feature on left them
                await make('vpn', 'folder');
                await make('vpn.ipsec', 'folder');
                await make('vpn.ipsec.connected', 'state');
                await make('firewall', 'folder');
                await make('firewall.rules', 'folder');
                await make(`firewall.rules.${RULE_KEY}`, 'channel');
                await make(`firewall.rules.${RULE_KEY}.enabled`, 'state', { role: 'switch.enable', write: true });
                await make('interfaces', 'folder');
                await make('interfaces.wan', 'channel');
                await make('interfaces.wan.up', 'state', { custom: { 'history.0': { enabled: true } } });
                await harness.changeAdapterConfig('opnsense', {
                    native: {
                        host: '127.0.0.1',
                        port,
                        tlsMode: 'fingerprint',
                        certFingerprint: CERT_FINGERPRINT,
                        apiKey: API_KEY,
                        apiSecret: API_SECRET,
                        enableVpn: false,
                        enableInterfaces: false,
                        enableFirewallRules: false,
                        enableAliases: false,
                    },
                });
                await harness.startAdapterAndWait(true);
            });

            after(() => mock.stop());

            it('removes their objects, but keeps those with history settings', async function () {
                this.timeout(30000);
                await waitFor(() => exists('gateways'));
                expect(await exists('vpn')).to.equal(false);
                expect(await exists('firewall')).to.equal(false);
                expect(await exists('interfaces.wan.up')).to.equal(true);
            });

            it('does not act on a kept switch of a switched-off feature', async function () {
                this.timeout(10000);
                await make(`firewall.rules.${RULE_KEY}.enabled`, 'state', { role: 'switch.enable', write: true });
                // the uuid next to it, as a kept subtree has it: without the guard the toggle would go out
                await make(`firewall.rules.${RULE_KEY}.uuid`, 'state', { type: 'string', role: 'text' });
                await harness.states.setStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.uuid`, { val: RULE, ack: true });
                await harness.states.setStateAsync(`opnsense.0.firewall.rules.${RULE_KEY}.enabled`, { val: true, ack: false });
                await new Promise(r => setTimeout(r, 1500));
                expect(mock.calls('POST', `/api/firewall/filter/toggle_rule/${RULE}/1`)).to.have.length(0);
            });

            it('refuses rule and alias commands from scripts', async function () {
                this.timeout(10000);
                const rule = await send('setRuleEnabled', { uuid: RULE, enabled: true });
                expect(rule.error).to.match(/Firewall rules are disabled/);
                const alias = await send('aliasAddEntry', { alias: 'iob_blocked', entry: '10.41.0.52' });
                expect(alias.error).to.match(/Firewall aliases are disabled/);
                expect(mock.calls('POST', `/api/firewall/filter/toggle_rule/${RULE}/1`)).to.have.length(0);
                expect(mock.calls('POST', '/api/firewall/alias_util/add/iob_blocked')).to.have.length(0);
            });
        });
    },
});
