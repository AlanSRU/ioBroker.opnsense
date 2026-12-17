import { expect } from 'chai';
import { FakeAdapter } from '../../test/fake-adapter';
import { fixtureData, keaData } from '../../test/fixtures/data';
import * as F from './features';
import { ObjectWriter } from './objects';
import { PresenceTracker } from './presence';
import { RateTracker } from './util';

/**
 * Role constraints from ioBroker.repochecker lib/config_StateRoles.js (2026-10-02) for every role
 * the adapter uses. A role missing here fails the test: check the checker before adding one.
 */
const ROLES: Record<string, { types: string[]; read?: boolean; write?: boolean }> = {
    text: { types: ['string'] },
    json: { types: ['string', 'json'] },
    indicator: { types: ['boolean'], read: true, write: false },
    'indicator.reachable': { types: ['boolean'], read: true, write: false },
    'indicator.working': { types: ['boolean'], read: true, write: false },
    'indicator.maintenance': { types: ['boolean'], read: true, write: false },
    'indicator.maintenance.unreach': { types: ['boolean'], read: true, write: false },
    value: { types: ['number'], read: true, write: false },
    'value.temperature': { types: ['number'], read: true, write: false },
    button: { types: ['boolean'], read: false, write: true },
    switch: { types: ['boolean'], read: true, write: true },
    'switch.enable': { types: ['boolean'], read: true, write: true },
    date: { types: ['string', 'number'], read: true },
    'info.firmware': { types: ['string'], read: true, write: false },
    'info.name': { types: ['string'], read: true, write: false },
    'info.ip': { types: ['string'], read: true, write: false },
    'info.mac': { types: ['string'], read: true, write: false },
    'info.port': { types: ['number'], read: true, write: false },
};

const LEASE_MAC = 'aa:bb:cc:00:00:01'; // leased and in the ARP table
const QUIET_MAC = 'aa:bb:cc:00:00:02'; // leased, no ARP entry

function ctxFor(fa: FakeAdapter, data: Record<string, unknown>, now = Date.now()): F.FeatureContext {
    return {
        w: new ObjectWriter(fa.asAdapter(), () => false),
        rates: new RateTracker(),
        now,
        fetch: <R>(path: string): Promise<R | undefined> => Promise.resolve(data[path] as R | undefined),
        // a path missing from the data is not offered; one set to undefined failed
        notOffered: (path: string): boolean => !(path in data),
    };
}

async function pollEverything(fa: FakeAdapter, data = fixtureData(), now = Date.now()): Promise<F.FeatureContext> {
    const ctx = ctxFor(fa, data, now);
    await F.pollSystemInfo(ctx);
    await F.pollSystemStatus(ctx);
    await F.pollInterfaces(ctx);
    await F.pollGateways(ctx);
    await F.pollServices(ctx, true);
    await F.pollNetwork(ctx, {
        watched: F.parseWatched([
            { enabled: true, name: 'Phone', mac: LEASE_MAC.toUpperCase(), interface: '' },
            { enabled: true, name: 'Laptop', mac: QUIET_MAC, interface: '' },
        ]),
        trackAll: true,
        tracker: new PresenceTracker(0),
    });
    await F.pollVpn(ctx);
    await F.pollCarp(ctx);
    await F.pollFirewallRules(ctx, '');
    await F.pollFirewallAliases(ctx);
    return ctx;
}

describe('uniqueKeys', () => {
    it('never gives a duplicate the id of another item', () => {
        const keys = F.uniqueKeys(['a', 'a', 'a_2', 'A'], n => n).map(([k]) => k);
        expect(keys).to.deep.equal(['a', 'a_3', 'a_2', 'A_4']);
    });

    it('keeps the plain suffixes when nothing collides', () => {
        expect(F.uniqueKeys(['x', 'y', 'x'], n => n).map(([k]) => k)).to.deep.equal(['x', 'y', 'x_2']);
    });
});

describe('features', () => {
    describe('object tree audit (E3009 and roles)', () => {
        let fa: FakeAdapter;
        before(async () => {
            fa = new FakeAdapter();
            // io-package instanceObjects
            fa.objects.set('info', { type: 'channel', common: { name: 'Information' }, native: {} });
            fa.objects.set('info.connection', {
                type: 'state',
                common: {
                    name: 'c',
                    type: 'boolean',
                    role: 'indicator.connected',
                    read: true,
                    write: false,
                    def: false,
                },
                native: {},
            });
            const data = fixtureData();
            // a completed update check, so the update states exist too
            Object.assign(data['/api/core/firmware/status'], {
                status: 'update',
                status_msg: 'There are 2 updates available.',
                status_reboot: '1',
                last_check: 'Wed Dec  2 06:30:00 UTC 2026',
                upgrade_packages: [{ name: 'opnsense', current_version: '26.7.10p1', new_version: '26.7.11' }],
            });
            await pollEverything(fa, data);
            // control objects created by main.ts
            const w = new ObjectWriter(fa.asAdapter(), () => false);
            await w.channel('control', 'Control');
            await w.defineState('control.reboot', F.button('Reboot the firewall'));
        });

        it('creates a parent object for every dotted id', () => {
            const missing: string[] = [];
            for (const id of fa.objects.keys()) {
                const parts = id.split('.');
                for (let i = 1; i < parts.length; i++) {
                    const parent = parts.slice(0, i).join('.');
                    if (!fa.objects.has(parent)) {
                        missing.push(`${parent} (for ${id})`);
                    }
                }
            }
            expect(missing).to.deep.equal([]);
        });

        it('never puts a device below a channel, nor children below a state', () => {
            for (const [id, obj] of fa.objects) {
                const parts = id.split('.');
                const ancestors = parts.slice(1).map((_, i) => fa.objects.get(parts.slice(0, i + 1).join('.'))?.type);
                if (obj.type === 'device') {
                    expect(ancestors, id).to.not.include('channel');
                    expect(ancestors, id).to.not.include('device');
                }
                expect(ancestors, id).to.not.include('state');
            }
        });

        it('uses only valid roles with matching type and read/write', () => {
            for (const [id, obj] of fa.objects) {
                if (obj.type !== 'state' || id === 'info.connection') {
                    continue;
                }
                const c = obj.common;
                const rule = ROLES[c.role];
                expect(rule, `${id}: role ${c.role}`).to.not.equal(undefined);
                expect(rule.types, `${id}: type`).to.include(c.type);
                if (rule.read !== undefined) {
                    expect(c.read, `${id}: read`).to.equal(rule.read);
                }
                if (rule.write !== undefined) {
                    expect(c.write, `${id}: write`).to.equal(rule.write);
                }
            }
        });

        it('gives every string and boolean state a default', () => {
            for (const [id, obj] of fa.objects) {
                const c = obj.common as ioBroker.StateCommon;
                if (obj.type === 'state' && c.role !== 'button' && (c.type === 'string' || c.type === 'boolean')) {
                    expect(c.def, id).to.not.equal(undefined);
                }
            }
        });

        it('only uses safe characters in ids', () => {
            for (const id of fa.objects.keys()) {
                expect(id).to.match(/^[A-Za-z0-9_.-]+$/);
            }
        });

        it('reports an available update after a completed check', () => {
            expect(fa.states.get('system.updateAvailable')).to.equal(true);
            expect(fa.states.get('system.latestVersion')).to.equal('26.7.11');
            expect(fa.states.get('system.updateNeedsReboot')).to.equal(true);
        });
    });

    describe('values', () => {
        let fa: FakeAdapter;
        before(async () => {
            fa = new FakeAdapter();
            await pollEverything(fa);
        });

        it('reports system facts', () => {
            expect(fa.states.get('system.version')).to.equal('26.7.10p1');
            expect(fa.states.get('system.versionName')).to.equal('Xenial Xenops');
            expect(fa.states.get('system.hostname')).to.equal('fw.example.lan');
            expect(fa.states.get('system.osVersion')).to.equal('FreeBSD 15.1-RELEASE-p7');
            expect(fa.states.get('system.cpuModel')).to.match(/^QEMU Virtual CPU/);
        });

        it('says nothing about updates before the firewall has checked', () => {
            expect(fa.objects.has('system.updateAvailable')).to.equal(false);
            expect(fa.objects.has('system.latestVersion')).to.equal(false);
        });

        it('reports system health', () => {
            expect(fa.states.get('system.uptime')).to.equal(295);
            expect(fa.states.get('system.uptimeText')).to.equal('00:04:55');
            expect(fa.states.get('system.load5')).to.equal(0.25);
            expect(fa.states.get('system.memoryTotal')).to.equal(3029);
            expect(fa.states.get('system.memoryUsage')).to.equal(18.9);
            expect(fa.states.get('system.diskUsage')).to.equal(18);
            expect(fa.states.get('system.mbufInUse')).to.equal(2556);
            expect(fa.states.get('system.cpuUsage')).to.equal(0.4);
            expect(fa.states.get('system.temperature')).to.equal(51.5); // hottest sensor
        });

        it('does not invent swap or temperature values the firewall does not have', async () => {
            expect(fa.objects.has('system.swapUsage')).to.equal(false); // {"swap":[]} on the VM
            const fb = new FakeAdapter();
            const data = fixtureData();
            data['/api/diagnostics/system/system_temperature'] = [];
            await F.pollSystemStatus(ctxFor(fb, data));
            expect(fb.objects.has('system.temperature')).to.equal(false);
        });

        it('reports assigned interfaces only', () => {
            expect(fa.objects.has('interfaces.lan')).to.equal(true);
            expect(fa.objects.has('interfaces.wan')).to.equal(true);
            expect(fa.objects.has('interfaces.lo0')).to.equal(false);
            expect([...fa.objects.keys()].filter(k => /^interfaces\.[^.]+$/.test(k))).to.have.length(2);
        });

        it('splits addresses and reads the string counters', () => {
            expect(fa.states.get('interfaces.lan.ipv4')).to.equal('10.41.0.1');
            expect(fa.states.get('interfaces.lan.subnetv4')).to.equal(24);
            expect(fa.states.get('interfaces.lan.up')).to.equal(true);
            expect(fa.states.get('interfaces.lan.mtu')).to.equal(1500);
            expect(fa.states.get('interfaces.lan.lineRate')).to.equal(1e10);
            expect(fa.states.get('interfaces.lan.rxBytes')).to.equal(102371);
            expect(fa.states.get('interfaces.wan.linkType')).to.equal('dhcp');
            expect(fa.states.get('interfaces.wan.gateway')).to.equal('192.0.2.1');
            expect(fa.states.get('interfaces.wan.mac')).to.equal('bc:24:11:00:00:02');
        });

        it('leaves out link-local IPv6 addresses', () => {
            expect(fa.objects.has('interfaces.wan.ipv6')).to.equal(false);
            expect(fa.objects.has('interfaces.lan.ipv6')).to.equal(false);
        });

        it('reads gateway latency and loss, and nothing for unmonitored gateways', () => {
            expect(fa.states.get('gateways.WAN_DHCP.online')).to.equal(true);
            expect(fa.states.get('gateways.WAN_DHCP.latency')).to.equal(0.5);
            expect(fa.states.get('gateways.WAN_DHCP.packetLoss')).to.equal(0);
            expect(fa.states.get('gateways.WAN_DHCP.monitorIp')).to.equal('192.0.2.1');
            expect(fa.states.get('gateways.WAN_DHCP6.online')).to.equal(true);
            expect(fa.objects.has('gateways.WAN_DHCP6.latency')).to.equal(false);
            expect(fa.objects.has('gateways.WAN_DHCP6.packetLoss')).to.equal(false);
            expect(fa.objects.has('gateways.WAN_DHCP6.address')).to.equal(false);
        });

        it('does not report a latency for a gateway with every probe lost', () => {
            expect(fa.states.get('gateways.TEST_DEAD.online')).to.equal(false);
            expect(fa.states.get('gateways.TEST_DEAD.packetLoss')).to.equal(100);
            expect(fa.objects.has('gateways.TEST_DEAD.latency')).to.equal(false);
        });

        it('keys services by their id, instances included', () => {
            expect(fa.states.get('services.unbound.running')).to.equal(true);
            expect(fa.states.get('services.dpinger_WAN_DHCP.description')).to.equal('Gateway WAN_DHCP');
            expect(fa.states.get('services.wireguard_c384a650-b0b7-4eaa-a552-c3d0fa17614b.running')).to.equal(true);
        });

        it('offers only a restart for locked services', () => {
            expect(fa.objects.has('services.cron.start')).to.equal(true);
            expect(fa.objects.has('services.cron.stop')).to.equal(true);
            expect(fa.objects.has('services.configd.restart')).to.equal(true);
            expect(fa.objects.has('services.configd.start')).to.equal(false);
            expect(fa.objects.has('services.configd.stop')).to.equal(false);
        });

        it('counts leases, ARP entries and pool usage', () => {
            expect(fa.states.get('network.leaseCount')).to.equal(4);
            expect(fa.states.get('network.arpCount')).to.equal(4); // the firewall's own (permanent) entries left out
            expect(fa.states.get('network.onlineCount')).to.equal(4);
            expect(fa.states.get('network.dhcp.lan.size')).to.equal(100);
            expect(fa.states.get('network.dhcp.lan.used')).to.equal(4);
            expect(fa.states.get('network.dhcp.lan.free')).to.equal(96);
            expect(fa.states.get('network.dhcp.lan.utilization')).to.equal(4);
            const hosts = JSON.parse(fa.states.get('network.hosts') as string) as Array<{ mac: string }>;
            expect(hosts.map(h => h.mac)).to.include(LEASE_MAC);
        });

        it('tracks presence from ARP and leases', () => {
            expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(true);
            expect(fa.states.get('devices.aa_bb_cc_00_00_01.ip')).to.equal('10.41.0.182');
            expect(fa.states.get('devices.aa_bb_cc_00_00_01.interface')).to.equal('lan');
            expect(fa.states.get('devices.aa_bb_cc_00_00_02.present')).to.equal(false);
            expect(fa.states.get('devices.aa_bb_cc_00_00_02.leaseEnds')).to.equal(1796277990_000);
            expect(fa.objects.get('devices.aa_bb_cc_00_00_01')?.common?.name).to.equal('Phone');
            // the firewall's own interface MAC (permanent ARP entry) is not a host
            expect(fa.objects.has('devices.bc_24_11_00_00_01')).to.equal(false);
        });

        it('takes host names, but not the "*" Dnsmasq uses for none', () => {
            expect(fa.states.get('devices.aa_bb_cc_00_00_03.hostname')).to.equal('tablet');
            expect(fa.objects.has('devices.aa_bb_cc_00_00_04.hostname')).to.equal(false);
        });

        it('resolves the ARP device of a host without lease to the interface id', () => {
            expect(fa.states.get('devices.02_00_00_00_00_10.interface')).to.equal('lan');
            expect(fa.states.get('devices.02_00_00_00_00_01.interface')).to.equal('wan');
        });

        it('reports OpenVPN servers with their clients, and client instances', () => {
            const srv = 'vpn.openvpn.servers.server7d1c0e5a-3b9f-4c51-9a8e-2f6b1c4d8e90';
            expect(fa.states.get(`${srv}.running`)).to.equal(true);
            expect(fa.states.get(`${srv}.clientCount`)).to.equal(1);
            const clients = JSON.parse(fa.states.get(`${srv}.clients`) as string);
            expect(clients[0]).to.include({ commonName: 'laptop', virtualAddress: '10.8.0.2', bytesReceived: 1200 });
            expect(clients[0]).to.not.have.property('user'); // UNDEF = certificate-only login
            const up = 'vpn.openvpn.clients.client4a2b9c1d-6e7f-4a8b-9c0d-1e2f3a4b5c6d';
            expect(fa.states.get(`${up}.connected`)).to.equal(true);
            expect(fa.states.get(`${up}.remoteHost`)).to.equal('198.51.100.20:1194');
            const down = 'vpn.openvpn.clients.client9f8e7d6c-5b4a-4321-8765-4321fedcba98';
            expect(fa.states.get(`${down}.state`)).to.equal('stopped');
            expect(fa.states.get(`${down}.connected`)).to.equal(false);
        });

        it('reports WireGuard instances and peers', () => {
            expect(fa.states.get('vpn.wireguard.wglab.up')).to.equal(true);
            expect(fa.states.get('vpn.wireguard.wglab.device')).to.equal('wg0');
            expect(fa.states.get('vpn.wireguard.wglab.listenPort')).to.equal(51820);
            expect(fa.states.get('vpn.wireguard.wglab.peerCount')).to.equal(1);
            expect(fa.states.get('vpn.wireguard.wglab.connectedPeers')).to.equal(1);
            const peer = 'vpn.wireguard.wglab.peers.Abc_def_ghiJKLmn';
            expect(fa.states.get(`${peer}.name`)).to.equal('labpeer');
            expect(fa.states.get(`${peer}.connected`)).to.equal(true);
            expect(fa.states.get(`${peer}.latestHandshake`)).to.equal(1796192634_000);
            expect(fa.states.get(`${peer}.txBytes`)).to.equal(2428);
        });

        it('reports IPsec tunnels', () => {
            expect(fa.states.get('vpn.ipsec.con1.connected')).to.equal(true);
            expect(fa.states.get('vpn.ipsec.con1.description')).to.equal('Office tunnel');
            expect(fa.states.get('vpn.ipsec.con1.installedFor')).to.equal(120);
            expect(fa.states.get('vpn.ipsec.con1.rxBytes')).to.equal(1000);
            expect(fa.states.get('vpn.ipsec.con1.txBytes')).to.equal(2500);
        });

        it('reports CARP', () => {
            expect(fa.states.get('carp.enabled')).to.equal(true);
            expect(fa.states.get('carp.maintenanceMode')).to.equal(false);
            expect(fa.states.get('carp.demotion')).to.equal(0);
            expect(fa.states.get('carp.vips.LAN_vhid41.master')).to.equal(true);
            expect(fa.states.get('carp.vips.LAN_vhid41.address')).to.equal('10.41.0.254');
            expect(fa.states.get('carp.vips.LAN_vhid41.vhid')).to.equal(41);
        });

        it('lists only rules the API can change, keyed by UUID', () => {
            const rules = [...fa.objects.keys()].filter(k => /^firewall\.rules\.[^.]+$/.test(k));
            expect(rules).to.have.length(4);
            const kids = 'firewall.rules.39a2eb3cce3f4d0c9280e827e8b940d3';
            expect(fa.states.get(`${kids}.enabled`)).to.equal(false);
            expect(fa.states.get(`${kids}.uuid`)).to.equal('39a2eb3c-ce3f-4d0c-9280-e827e8b940d3');
            expect(fa.states.get(`${kids}.interface`)).to.equal('LAN');
            expect(fa.states.get(`${kids}.action`)).to.equal('block');
            expect(fa.states.get('firewall.rules.acaeef0a989a426293fb1dbaeba9e81e.enabled')).to.equal(true);
        });

        it('lists own aliases only, with their entries', () => {
            expect(fa.objects.has('firewall.aliases.bogons')).to.equal(false);
            expect(fa.objects.has('firewall.aliases.__lan_network')).to.equal(false);
            expect(JSON.parse(fa.states.get('firewall.aliases.iob_blocked.entries') as string)).to.deep.equal([
                '10.41.0.50',
                '10.41.0.51',
            ]);
            expect(fa.states.get('firewall.aliases.iob_blocked.entryCount')).to.equal(2);
            expect(fa.states.get('firewall.aliases.iob_blocked.resolvedCount')).to.equal(2);
            expect(fa.states.get('firewall.aliases.iob_blocked.type')).to.equal('host');
        });
    });

    describe('dynamic changes', () => {
        it('takes the version from system information when the firmware status is not permitted', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            delete data['/api/core/firmware/status']; // 403 without "System: Firmware": fetch gives undefined
            await F.pollSystemInfo(ctxFor(fa, data));
            expect(fa.states.get('system.version')).to.equal('26.7.10p1');
            expect(fa.objects.has('system.versionName')).to.equal(false);
            expect(fa.states.get('system.hostname')).to.equal('fw.example.lan');
        });

        it('computes interface rates across polls', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data, 0);
            await F.pollInterfaces(ctx);
            expect(fa.objects.has('interfaces.wan.rxRate')).to.equal(false);
            const wan = data['/api/diagnostics/traffic/interface'].interfaces.wan;
            wan['bytes received'] = String(Number(wan['bytes received']) + 125_000);
            ctx.now = 10_000;
            await F.pollInterfaces(ctx);
            expect(fa.states.get('interfaces.wan.rxRate')).to.equal(100_000);
        });

        it('removes entities that disappeared from the firewall', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data);
            await F.pollGateways(ctx);
            expect(fa.objects.has('gateways.TEST_DEAD.online')).to.equal(true);
            data['/api/routes/gateway/status'].items.pop();
            await F.pollGateways(ctx);
            expect(fa.objects.has('gateways.TEST_DEAD')).to.equal(false);
            expect(fa.objects.has('gateways.WAN_DHCP.online')).to.equal(true);
        });

        it('leaves everything alone when an endpoint is unavailable', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data);
            await F.pollGateways(ctx);
            delete data['/api/routes/gateway/status'];
            await F.pollGateways(ctx);
            expect(fa.objects.has('gateways.WAN_DHCP.online')).to.equal(true);
        });

        it('keeps removed entities whose objects carry history settings', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data);
            await F.pollGateways(ctx);
            const id = 'gateways.WAN_DHCP.latency';
            const obj = fa.objects.get(id)!;
            fa.objects.set(id, {
                ...obj,
                common: { ...obj.common, custom: { 'history.0': { enabled: true } } },
            } as ioBroker.SettableObject);
            data['/api/routes/gateway/status'].items = [];
            await F.pollGateways(ctx);
            await F.pollGateways(ctx);
            expect(fa.objects.has(id)).to.equal(true);
            expect(fa.objects.has('gateways.TEST_DEAD')).to.equal(false);
            expect(fa.logs.length).to.equal(1);
        });

        it('marks a WireGuard peer offline and drops a removed peer', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data);
            await F.pollVpn(ctx);
            const peer = data['/api/wireguard/service/show'].rows[1];
            peer['peer-status'] = 'offline';
            await F.pollVpn(ctx);
            expect(fa.states.get('vpn.wireguard.wglab.peers.Abc_def_ghiJKLmn.connected')).to.equal(false);
            expect(fa.states.get('vpn.wireguard.wglab.connectedPeers')).to.equal(0);
            data['/api/wireguard/service/show'].rows.pop();
            await F.pollVpn(ctx);
            expect(fa.objects.has('vpn.wireguard.wglab.peers.Abc_def_ghiJKLmn')).to.equal(false);
        });

        it('creates no VPN or CARP tree on a firewall without them', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const empty = { total: 0, rowCount: 0, current: 1, rows: [] };
            data['/api/openvpn/service/search_sessions'] = empty;
            data['/api/wireguard/service/show'] = empty;
            data['/api/ipsec/sessions/search_phase1'] = empty;
            data['/api/diagnostics/interface/get_vip_status'] = { ...empty, carp: { demotion: '0', allow: '1' } };
            const ctx = ctxFor(fa, data);
            await F.pollVpn(ctx);
            await F.pollCarp(ctx);
            expect(fa.objects.has('vpn')).to.equal(false);
            expect(fa.objects.has('carp')).to.equal(false);
        });

        it('reads Kea leases and pools, counting only active leases', async () => {
            const fa = new FakeAdapter();
            const data = { ...fixtureData(), ...keaData() };
            delete data['/api/dnsmasq/leases/search'];
            await F.pollNetwork(ctxFor(fa, data), { watched: [], trackAll: false, tracker: new PresenceTracker(0) });
            expect(fa.states.get('network.leaseCount')).to.equal(1);
            expect(fa.states.get('network.dhcp.lan.size')).to.equal(20);
            expect(fa.states.get('network.dhcp.lan.used')).to.equal(1);
        });

        it('removes pool objects when the DHCP range goes away', async () => {
            const fa = new FakeAdapter();
            const data = fixtureData();
            const ctx = ctxFor(fa, data);
            const opts = { watched: [], trackAll: false, tracker: new PresenceTracker(0) };
            await F.pollNetwork(ctx, opts);
            expect(fa.objects.has('network.dhcp.lan.utilization')).to.equal(true);
            data['/api/dnsmasq/settings/search_range'].rows = [];
            await F.pollNetwork(ctx, opts);
            expect(fa.objects.has('network.dhcp')).to.equal(false);
        });

        it('keeps state names the user changed, but channel names follow the firewall', async () => {
            const fa = new FakeAdapter();
            const common = (id: string): ioBroker.StateCommon => {
                const obj = fa.objects.get(id);
                expect(obj, id).to.not.equal(undefined);
                return (obj as ioBroker.SettableObject).common as ioBroker.StateCommon;
            };
            await pollEverything(fa);
            common('system.uptime').name = 'My uptime';
            common('interfaces.lan').name = 'My LAN';
            await pollEverything(fa);
            expect(common('system.uptime').name).to.equal('My uptime');
            expect(common('interfaces.lan').name).to.not.equal('My LAN');
        });

        describe('a failed query keeps the last values', () => {
            const opts = { watched: [], trackAll: false, tracker: new PresenceTracker(0) };
            const afterFailure = async (path: string): Promise<FakeAdapter> => {
                const fa = new FakeAdapter();
                const data: Record<string, unknown> = fixtureData();
                const ctx = ctxFor(fa, data);
                await F.pollNetwork(ctx, opts);
                data[path] = undefined;
                await F.pollNetwork(ctx, opts);
                return fa;
            };

            it('ARP table: online count and host list', async () => {
                const before = new FakeAdapter();
                await F.pollNetwork(ctxFor(before, fixtureData()), opts);
                const fa = await afterFailure('/api/diagnostics/interface/search_arp');
                expect(fa.states.get('network.onlineCount')).to.be.above(0);
                expect(fa.states.get('network.onlineCount')).to.equal(before.states.get('network.onlineCount'));
                expect(fa.states.get('network.hosts')).to.equal(before.states.get('network.hosts'));
            });

            it('Dnsmasq leases while Kea answers with no rows: lease count and pools', async () => {
                const fa = await afterFailure('/api/dnsmasq/leases/search');
                expect(fa.states.get('network.leaseCount')).to.be.above(0);
                expect(fa.objects.has('network.dhcp.lan.size')).to.equal(true);
            });

            it('Dnsmasq leases: host list', async () => {
                const before = new FakeAdapter();
                await F.pollNetwork(ctxFor(before, fixtureData()), opts);
                const fa = await afterFailure('/api/dnsmasq/leases/search');
                expect(fa.states.get('network.hosts')).to.equal(before.states.get('network.hosts'));
            });

            it('reports which part of the host data is complete', async () => {
                const poll = async (failed?: string): Promise<{ hostsKnown: boolean; ifacesKnown: boolean }> => {
                    const data: Record<string, unknown> = fixtureData();
                    if (failed) {
                        data[failed] = undefined;
                    }
                    const r = await F.pollNetwork(ctxFor(new FakeAdapter(), data), opts);
                    return { hostsKnown: r!.hostsKnown, ifacesKnown: r!.ifacesKnown };
                };
                expect(await poll()).to.deep.equal({ hostsKnown: true, ifacesKnown: true });
                expect(await poll('/api/diagnostics/interface/search_arp')).to.deep.equal({
                    hostsKnown: false,
                    ifacesKnown: true,
                });
                expect(await poll('/api/dnsmasq/leases/search')).to.deep.equal({
                    hostsKnown: false,
                    ifacesKnown: true,
                });
                expect(await poll('/api/interfaces/overview/interfaces_info')).to.deep.equal({
                    hostsKnown: true,
                    ifacesKnown: false,
                });
                // an ARP table the API user may not read is not a failure: the leases are the whole host list
                const data: Record<string, unknown> = fixtureData();
                delete data['/api/diagnostics/interface/search_arp'];
                const r = await F.pollNetwork(ctxFor(new FakeAdapter(), data), opts);
                expect(r!.hostsKnown).to.equal(true);
                expect(r!.sightings.length).to.be.above(0);
            });

            it('Dnsmasq ranges: pools', async () => {
                const fa = await afterFailure('/api/dnsmasq/settings/search_range');
                expect(fa.objects.has('network.dhcp.lan.size')).to.equal(true);
            });

            it('but a backend the firewall does not offer counts as not in use', async () => {
                const fa = new FakeAdapter();
                const data = { ...fixtureData(), ...keaData() };
                delete data['/api/dnsmasq/leases/search'];
                await F.pollNetwork(ctxFor(fa, data), opts);
                expect(fa.states.get('network.leaseCount')).to.equal(1);
            });
        });

        it('pools ignore other range types and malformed rows', () => {
            const pools = F.dnsmasqPools([
                { interface: 'lan', start_addr: '10.0.0.10', end_addr: '10.0.0.19', domain_type: 'range' },
                { interface: 'lan', start_addr: '10.0.0.30', end_addr: '10.0.0.20' },
                { interface: 'opt1', start_addr: 'fd00::1', end_addr: 'fd00::ff' },
            ]);
            expect(pools).to.deep.equal([{ interface: 'lan', from: 167772170, to: 167772179 }]);
            const usage = F.poolUsage(pools, [
                { mac: 'a', ip: '10.0.0.10' },
                { mac: 'b', ip: '10.0.0.10' },
                { mac: 'c', ip: '10.0.0.50' },
            ]);
            expect(usage.get('lan')).to.deep.equal({ size: 10, used: 1 });
        });

        it('maps Kea pools in CIDR form to the interface holding them', () => {
            const pools = F.keaPools(
                [{ pools: '10.41.0.128/26\n192.168.99.1-192.168.99.9' }],
                [{ identifier: 'lan', addr4: '10.41.0.1/24' }],
            );
            expect(pools).to.have.length(1);
            expect(pools[0].interface).to.equal('lan');
            expect(pools[0].to - pools[0].from + 1).to.equal(64);
        });

        describe('presence probing', () => {
            const opts = (tracker: PresenceTracker, probe?: (ip: string) => Promise<boolean>): F.PresenceOptions => ({
                watched: F.parseWatched([{ enabled: true, name: 'Phone', mac: LEASE_MAC, interface: 'LAN' }]),
                trackAll: false,
                tracker,
                probe,
            });
            const quiet = (): Record<string, any> => {
                const d = fixtureData();
                d['/api/dnsmasq/leases/search'].rows = [];
                d['/api/diagnostics/interface/search_arp'].rows = [];
                return d;
            };

            it('maps a configured interface description to its id', async () => {
                const fa = new FakeAdapter();
                const r = await F.pollNetwork(ctxFor(fa, fixtureData()), opts(new PresenceTracker(0)));
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.interface')).to.equal('lan');
                expect(r!.wake.get(LEASE_MAC)).to.equal('lan');
                expect(r!.ifaceIds.get('vtnet1')).to.equal('wan');
            });

            it('probes a device in its grace period and keeps it present when it answers', async () => {
                const fa = new FakeAdapter();
                const tracker = new PresenceTracker(120_000);
                await F.pollNetwork(ctxFor(fa, fixtureData(), 0), opts(tracker));
                const probed: string[] = [];
                await F.pollNetwork(
                    ctxFor(fa, quiet(), 60_000),
                    opts(tracker, ip => {
                        probed.push(ip);
                        return Promise.resolve(true);
                    }),
                );
                expect(probed).to.deep.equal(['10.41.0.182']);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(true);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.lastSeen')).to.equal(60_000);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.unreachable')).to.equal(false);
            });

            it('reports the device away once the grace period ends without an answer', async () => {
                const fa = new FakeAdapter();
                const tracker = new PresenceTracker(120_000);
                await F.pollNetwork(ctxFor(fa, fixtureData(), 0), opts(tracker));
                await F.pollNetwork(
                    ctxFor(fa, quiet(), 60_000),
                    opts(tracker, () => Promise.resolve(false)),
                );
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(true);
                let calls = 0;
                await F.pollNetwork(
                    ctxFor(fa, quiet(), 200_000),
                    opts(tracker, () => {
                        calls++;
                        return Promise.resolve(false);
                    }),
                );
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(false);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.unreachable')).to.equal(true);
                expect(calls, 'no probe once the device is away').to.equal(0);
            });

            it('reports an auto-tracked host away once it is gone from DHCP and ARP', async () => {
                const fa = new FakeAdapter();
                const tracker = new PresenceTracker(120_000);
                const all = { watched: [], trackAll: true, tracker };
                await F.pollNetwork(ctxFor(fa, fixtureData(), 0), all);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(true);
                await F.pollNetwork(ctxFor(fa, quiet(), 200_000), all);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(false);
            });

            it('does not report a device away when the ARP query failed', async () => {
                const fa = new FakeAdapter();
                const tracker = new PresenceTracker(120_000);
                await F.pollNetwork(ctxFor(fa, fixtureData(), 0), opts(tracker));
                const noArp = fixtureData();
                delete noArp['/api/diagnostics/interface/search_arp'];
                await F.pollNetwork(ctxFor(fa, noArp, 200_000), opts(tracker));
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(true);
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.lastSeen')).to.equal(0);
            });

            it('ignores a ping answer from an address that now belongs to another device', async () => {
                const fa = new FakeAdapter();
                const tracker = new PresenceTracker(120_000);
                await F.pollNetwork(ctxFor(fa, fixtureData(), 0), opts(tracker));
                const taken = quiet();
                taken['/api/diagnostics/interface/search_arp'].rows = [
                    { mac: '02:00:00:00:00:99', ip: '10.41.0.182', intf: 'vtnet0', expired: false, permanent: false },
                ];
                await F.pollNetwork(
                    ctxFor(fa, taken, 200_000),
                    opts(tracker, () => Promise.resolve(true)),
                );
                expect(fa.states.get('devices.aa_bb_cc_00_00_01.present')).to.equal(false);
            });

            it('does not probe devices that are seen, and probes at most a few per poll', async () => {
                const tracker = new PresenceTracker(120_000);
                const many = F.parseWatched(
                    Array.from({ length: 6 }, (_, i) => ({
                        enabled: true,
                        name: `d${i}`,
                        mac: `02:00:00:00:01:0${i}`,
                    })),
                );
                for (const d of many) {
                    tracker.seed(d.mac, 1, `10.41.0.${10 + Number(d.mac.slice(-1))}`);
                }
                let calls = 0;
                const fa = new FakeAdapter();
                await F.pollNetwork(ctxFor(fa, fixtureData(), 50_000), {
                    watched: many,
                    trackAll: false,
                    tracker,
                    probe: () => {
                        calls++;
                        return Promise.resolve(false);
                    },
                });
                expect(calls).to.equal(F.MAX_PROBES_PER_POLL);
                // the next poll probes the devices that had to wait, not the same three again
                const probed: string[] = [];
                await F.pollNetwork(ctxFor(fa, fixtureData(), 55_000), {
                    watched: many,
                    trackAll: false,
                    tracker,
                    probe: ip => {
                        probed.push(ip);
                        return Promise.resolve(false);
                    },
                });
                expect(probed).to.deep.equal(['10.41.0.13', '10.41.0.14', '10.41.0.15']);
                let seenCalls = 0;
                await F.pollNetwork(
                    ctxFor(fa, fixtureData(), 60_000),
                    opts(new PresenceTracker(120_000), () => {
                        seenCalls++;
                        return Promise.resolve(true);
                    }),
                );
                expect(seenCalls, 'device online in ARP is not probed').to.equal(0);
            });
        });

        it('creates no service buttons when control is off, and removes existing ones', async () => {
            const fa = new FakeAdapter();
            const ctx = ctxFor(fa, fixtureData());
            await F.pollServices(ctx, true);
            expect(fa.objects.has('services.unbound.restart')).to.equal(true);
            await F.pollServices(ctx, false);
            expect(fa.objects.has('services.unbound.restart')).to.equal(false);
            expect(fa.objects.has('services.unbound.running')).to.equal(true);
        });

        it('returns the service index with the OPNsense ids', async () => {
            const idx = await F.pollServices(ctxFor(new FakeAdapter(), fixtureData()), true);
            expect(idx!.get('dpinger_WAN_DHCP')).to.deep.equal({
                id: 'dpinger/WAN_DHCP',
                description: 'Gateway WAN_DHCP',
                locked: false,
            });
            expect(idx!.get('pf')!.locked).to.equal(true);
        });

        it('makes the rule switch writable only when switching is allowed', async () => {
            const id = 'firewall.rules.39a2eb3cce3f4d0c9280e827e8b940d3.enabled';
            const fa = new FakeAdapter();
            await F.pollFirewallRules(ctxFor(fa, fixtureData()), '');
            expect(fa.objects.get(id)!.common).to.include({ role: 'indicator', write: false });
            const fb = new FakeAdapter();
            await F.pollFirewallRules(ctxFor(fb, fixtureData()), '', true);
            expect(fb.objects.get(id)!.common).to.include({ role: 'switch.enable', write: true });
        });

        it('filters rules by description, case-insensitively', async () => {
            const fa = new FakeAdapter();
            const idx = await F.pollFirewallRules(ctxFor(fa, fixtureData()), '[IOB]');
            expect([...idx!.values()]).to.deep.equal(['39a2eb3c-ce3f-4d0c-9280-e827e8b940d3']);
            expect(fa.objects.has('firewall.rules.acaeef0a989a426293fb1dbaeba9e81e')).to.equal(false);
        });
    });

    it('toLeases skips inactive Kea leases and blank host names', () => {
        const leases = F.toLeases([
            { hwaddr: 'AA:BB:CC:00:00:09', address: '10.0.0.9', hostname: '*', expire: 10, if_name: 'lan' },
            { hwaddr: 'aa:bb:cc:00:00:0a', address: '10.0.0.10', state: '1' },
            { hwaddr: 'nope' },
        ]);
        expect(leases).to.deep.equal([
            { mac: 'aa:bb:cc:00:00:09', ip: '10.0.0.9', hostname: undefined, interface: 'lan', expires: 10_000 },
        ]);
    });

    it('parseWatched drops invalid and duplicate rows', () => {
        const rows = F.parseWatched([
            { mac: 'aa:bb:cc:dd:ee:ff', name: ' A ' },
            { mac: 'AA-BB-CC-DD-EE-FF', name: 'dup' },
            { mac: 'nope' },
            { mac: '11:22:33:44:55:66', enabled: false },
        ]);
        expect(rows).to.deep.equal([
            { enabled: true, name: 'A', mac: 'aa:bb:cc:dd:ee:ff', interface: '' },
            { enabled: false, name: '11:22:33:44:55:66', mac: '11:22:33:44:55:66', interface: '' },
        ]);
    });
});
