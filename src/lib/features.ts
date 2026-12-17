import type { Query } from './client';
import type { ObjectWriter, StateSpec } from './objects';
import { collectSightings, type Lease, type PresenceTracker, type Sighting } from './presence';
import type * as T from './types';
import {
    cpuUsageFromTop,
    ipv4ToNumber,
    leadingNumber,
    macId,
    normalizeMac,
    parseLoadAvg,
    parseUptime,
    type RateTracker,
    sanitizeId,
    splitCidr,
    toBool,
    toNumber,
    toStr,
} from './util';

/** What a feature poller needs from the adapter. */
export interface FeatureContext {
    w: ObjectWriter;
    /** GET an endpoint. Resolves undefined when the endpoint is not available on this firewall. */
    fetch<R>(path: string, query?: Query): Promise<R | undefined>;
    /**
     * True when fetch gave undefined because the firewall does not offer the endpoint or the API user may not
     * read it (not installed, missing privilege), rather than because the query failed this time.
     */
    notOffered(path: string): boolean;
    rates: RateTracker;
    now: number;
}

/** The endpoint that doubles as liveness probe: cheap, and readable by any user with dashboard access. */
export const PROBE_PATH = '/api/diagnostics/system/system_time';

// ---- shared state specs -----------------------------------------------------------------

const text = (name: string): StateSpec => ({ name, type: 'string', role: 'text' });
const json = (name: string): StateSpec => ({ name, type: 'string', role: 'json' });
const indicator = (name: string, role = 'indicator'): StateSpec => ({ name, type: 'boolean', role });
const num = (name: string, unit?: string, role = 'value'): StateSpec => ({
    name,
    type: 'number',
    role,
    ...(unit ? { unit } : {}),
});
const percent = (name: string): StateSpec => ({ ...num(name, '%'), min: 0, max: 100 });
export const button = (name: string): StateSpec => ({
    name,
    type: 'boolean',
    role: 'button',
    read: false,
    write: true,
});
/** `<p>.unreachable` (role indicator.maintenance.unreach, inverted) next to a reachable flag, for the type detector. */
function unreachable(w: ObjectWriter, p: string, reachable: boolean | undefined): Promise<void> {
    return w.state(
        `${p}.unreachable`,
        indicator('Not reachable', 'indicator.maintenance.unreach'),
        reachable === undefined ? undefined : !reachable,
    );
}

export const toggle = (name: string, role = 'switch'): StateSpec => ({ name, type: 'boolean', role, write: true });

/**
 * Gives each item a unique, stable id segment; duplicates get a numeric suffix in list order.
 * Ids that differ only in letter case count as duplicates. A suffix never takes the id of another item
 * (names a, a, a_2 give a, a_3, a_2).
 */
export function uniqueKeys<I>(items: I[], keyOf: (i: I) => string): Array<[string, I]> {
    const bases = items.map(item => sanitizeId(keyOf(item)));
    const taken = new Set<string>();
    const out: Array<[string, I]> = [];
    // first come, first served for each id as named, so a later duplicate cannot push a real name aside
    const first = new Map<string, number>();
    bases.forEach((b, i) => {
        if (!first.has(b.toLowerCase())) {
            first.set(b.toLowerCase(), i);
            taken.add(b.toLowerCase());
        }
    });
    bases.forEach((base, i) => {
        let key = base;
        if (first.get(base.toLowerCase()) !== i) {
            let n = 2;
            while (taken.has(`${base}_${n}`.toLowerCase())) {
                n++;
            }
            key = `${base}_${n}`;
            taken.add(key.toLowerCase());
        }
        out.push([key, items[i]]);
    });
    return out;
}

/** Rows of a bootgrid `search…` answer, or undefined when the endpoint gave nothing usable. */
function rowsOf<R>(r: T.SearchResult<R> | undefined): R[] | undefined {
    return r && Array.isArray(r.rows) ? r.rows : undefined;
}

// ---- system ---------------------------------------------------------------------------------

/** Firmware states in which OPNsense offers an update. */
const UPDATE_STATES = new Set(['update', 'upgrade']);

/** Slow-changing system facts: versions, update status, host name, CPU model. */
export async function pollSystemInfo(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const fw = await ctx.fetch<T.FirmwareStatus>('/api/core/firmware/status');
    const info = await ctx.fetch<T.SystemInformation>('/api/diagnostics/system/system_information');
    const cpu = await ctx.fetch<string[]>('/api/diagnostics/cpu_usage/get_c_p_u_type');
    await w.channel('system', 'System');
    if (fw) {
        const version = toStr(fw.product?.product_version) ?? toStr(fw.product_version);
        await w.state('system.version', { name: 'OPNsense version', type: 'string', role: 'info.firmware' }, version);
        await w.state('system.versionName', text('Release name'), toStr(fw.product?.product_nickname));
        // "none" means either up to date or not checked yet; only a completed check says more
        const status = toStr(fw.status);
        const checked = !!toStr(fw.last_check);
        if (checked && status) {
            const available = UPDATE_STATES.has(status);
            const target = Array.isArray(fw.upgrade_packages)
                ? toStr(fw.upgrade_packages.find(p => p?.name === 'opnsense')?.new_version)
                : undefined;
            await w.state(
                'system.updateAvailable',
                indicator('Firmware update available', 'indicator.maintenance'),
                available,
            );
            await w.state('system.latestVersion', text('Latest available version'), available ? target : version);
            await w.state('system.updateStatus', text('Update status'), toStr(fw.status_msg));
            await w.state(
                'system.updateNeedsReboot',
                indicator('Update requires a reboot'),
                available ? toStr(fw.status_reboot) === '1' : false,
            );
            await w.state('system.lastUpdateCheck', text('Last update check'), toStr(fw.last_check));
        }
    }
    if (info) {
        await w.state('system.hostname', { name: 'Host name', type: 'string', role: 'info.name' }, toStr(info.name));
        const versions = Array.isArray(info.versions) ? info.versions : [];
        await w.state(
            'system.osVersion',
            text('Operating system'),
            versions.find(v => /freebsd|hardenedbsd/i.test(v)),
        );
        if (!fw) {
            // the firmware status needs "System: Firmware"; the dashboard privilege still gives "OPNsense 26.7.10p1-amd64"
            const own = versions.map(v => /^OPNsense\s+(\S+?)(?:-[a-z0-9_]+)?$/i.exec(v)?.[1]).find(Boolean);
            await w.state('system.version', { name: 'OPNsense version', type: 'string', role: 'info.firmware' }, own);
        }
    }
    if (Array.isArray(cpu)) {
        await w.state('system.cpuModel', text('CPU model'), toStr(cpu[0]));
    }
}

/** System health. Its first call is the liveness probe. */
export async function pollSystemStatus(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const time = await ctx.fetch<T.SystemTime>(PROBE_PATH);
    if (!time) {
        return;
    }
    await w.channel('system', 'System');
    const load = parseLoadAvg(time.loadavg);
    await w.state('system.load1', num('Load average (1 min)'), load[0]);
    await w.state('system.load5', num('Load average (5 min)'), load[1]);
    await w.state('system.load15', num('Load average (15 min)'), load[2]);
    await w.state('system.uptime', num('Uptime', 's'), parseUptime(time.uptime));
    await w.state('system.uptimeText', text('Uptime (as reported)'), toStr(time.uptime));

    const res = await ctx.fetch<T.SystemResources>('/api/diagnostics/system/system_resources');
    const memTotal = toNumber(res?.memory?.total);
    const memUsed = toNumber(res?.memory?.used);
    if (memTotal && memUsed !== undefined) {
        await w.state('system.memoryUsage', percent('Memory usage'), Math.round((memUsed / memTotal) * 1000) / 10);
        await w.state('system.memoryTotal', num('Memory', 'MB'), Math.round(memTotal / 1048576));
    }

    const disk = await ctx.fetch<T.SystemDisk>('/api/diagnostics/system/system_disk');
    const root = Array.isArray(disk?.devices) ? disk.devices.find(d => d?.mountpoint === '/') : undefined;
    await w.state('system.diskUsage', percent('Disk usage (root file system)'), toNumber(root?.used_pct));

    const swap = await ctx.fetch<T.SystemSwap>('/api/diagnostics/system/system_swap');
    if (Array.isArray(swap?.swap) && swap.swap.length) {
        const total = swap.swap.reduce((n, s) => n + (toNumber(s.total) ?? 0), 0);
        const used = swap.swap.reduce((n, s) => n + (toNumber(s.used) ?? 0), 0);
        await w.state(
            'system.swapUsage',
            percent('Swap usage'),
            total ? Math.round((used / total) * 1000) / 10 : undefined,
        );
    }

    const mbuf = await ctx.fetch<T.SystemMbuf>('/api/diagnostics/system/system_mbuf');
    const mstat = mbuf?.['mbuf-statistics'];
    if (mstat) {
        await w.state('system.mbufInUse', num('Network buffers (mbufs) in use'), toNumber(mstat['mbuf-current']));
    }

    // Boxes without sensors report an empty list; the hottest sensor stands for the box.
    const temps = await ctx.fetch<T.Temperature[]>('/api/diagnostics/system/system_temperature');
    if (Array.isArray(temps) && temps.length) {
        const values = temps.map(t => toNumber(t?.temperature)).filter((v): v is number => v !== undefined && v > 0);
        if (values.length) {
            await w.state('system.temperature', num('Temperature', '°C', 'value.temperature'), Math.max(...values));
        }
    }

    const activity = await ctx.fetch<T.Activity>('/api/diagnostics/activity/get_activity');
    await w.state('system.cpuUsage', percent('CPU usage'), cpuUsageFromTop(activity?.headers));
}

// ---- interfaces & gateways -------------------------------------------------------------------

/** First global (not link-local) IPv6 address of an interface. */
function globalIpv6(i: T.InterfaceInfo): { address?: string; prefix?: number } {
    if (toStr(i.addr6)) {
        return splitCidr(i.addr6);
    }
    const g = Array.isArray(i.ipv6)
        ? i.ipv6.find(a => a && !a['link-local'] && !/^fe80:/i.test(a.ipaddr ?? ''))
        : undefined;
    return splitCidr(g?.ipaddr);
}

/** Assigned interfaces: status, addresses, counters and computed traffic rates. */
export async function pollInterfaces(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const list = rowsOf(await ctx.fetch<T.SearchResult<T.InterfaceInfo>>('/api/interfaces/overview/interfaces_info'));
    if (!list) {
        return;
    }
    const traffic = await ctx.fetch<{ interfaces?: Record<string, T.InterfaceTraffic> }>(
        '/api/diagnostics/traffic/interface',
    );
    // Only assigned interfaces have an identifier; the loopback is left out.
    const assigned = list.filter(i => toStr(i.identifier) && !/^lo\d+$/.test(i.device ?? ''));
    await w.folder('interfaces', 'Interfaces');
    const keys: string[] = [];
    for (const [key, i] of uniqueKeys(assigned, i => i.identifier ?? 'interface')) {
        keys.push(key);
        const p = `interfaces.${key}`;
        const t = traffic?.interfaces?.[i.identifier ?? ''];
        const v4 = splitCidr(i.addr4);
        const v6 = globalIpv6(i);
        const status = toStr(i.status);
        await w.channel(p, toStr(i.description) || key);
        await w.state(`${p}.name`, text('Interface id'), toStr(i.identifier));
        await w.state(`${p}.description`, text('Description'), toStr(i.description));
        await w.state(`${p}.device`, text('Device'), toStr(i.device));
        await w.state(`${p}.enabled`, indicator('Enabled'), toBool(i.enabled));
        await w.state(`${p}.status`, text('Link status'), status);
        await w.state(`${p}.up`, indicator('Link up'), status === undefined ? undefined : /^up$/i.test(status));
        await w.state(`${p}.linkType`, text('Address configuration'), toStr(i.link_type));
        await w.state(`${p}.ipv4`, { name: 'IPv4 address', type: 'string', role: 'info.ip' }, v4.address);
        await w.state(`${p}.subnetv4`, num('IPv4 prefix length'), v4.prefix);
        await w.state(`${p}.ipv6`, text('IPv6 address'), v6.address);
        await w.state(`${p}.subnetv6`, num('IPv6 prefix length'), v6.prefix);
        await w.state(`${p}.mac`, { name: 'MAC address', type: 'string', role: 'info.mac' }, toStr(i.macaddr));
        await w.state(`${p}.mtu`, num('MTU'), toNumber(i.mtu));
        await w.state(`${p}.media`, text('Media (speed/duplex)'), toStr(i.media));
        await w.state(
            `${p}.gateway`,
            text('Gateway'),
            Array.isArray(i.gateways)
                ? i.gateways.filter(g => typeof g === 'string').join(', ') || undefined
                : undefined,
        );
        if (t) {
            const rxBytes = toNumber(t['bytes received']);
            const txBytes = toNumber(t['bytes transmitted']);
            await w.state(`${p}.lineRate`, num('Line rate', 'bit/s'), leadingNumber(t['line rate']) || undefined);
            await w.state(`${p}.rxBytes`, num('Received', 'B'), rxBytes);
            await w.state(`${p}.txBytes`, num('Sent', 'B'), txBytes);
            await w.state(`${p}.rxPackets`, num('Packets received'), toNumber(t['packets received']));
            await w.state(`${p}.txPackets`, num('Packets sent'), toNumber(t['packets transmitted']));
            await w.state(`${p}.rxErrors`, num('Receive errors'), toNumber(t['input errors']));
            await w.state(`${p}.txErrors`, num('Send errors'), toNumber(t['output errors']));
            await w.state(`${p}.collisions`, num('Collisions'), toNumber(t.collisions));
            await w.state(
                `${p}.rxRate`,
                num('Receive rate', 'bit/s'),
                ctx.rates.bitsPerSecond(`${p}.rx`, rxBytes, ctx.now),
            );
            await w.state(
                `${p}.txRate`,
                num('Send rate', 'bit/s'),
                ctx.rates.bitsPerSecond(`${p}.tx`, txBytes, ctx.now),
            );
        }
    }
    for (const gone of await w.removeStale('interfaces', keys)) {
        ctx.rates.forget(`interfaces.${gone}.`);
    }
}

/** dpinger states of a gateway OPNsense treats as unusable. */
const GATEWAY_DOWN = new Set(['down', 'force_down']);

/** Gateway monitoring: status, latency, packet loss. */
export async function pollGateways(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const r = await ctx.fetch<{ items?: T.GatewayStatus[] }>('/api/routes/gateway/status');
    if (!r || !Array.isArray(r.items)) {
        return;
    }
    await w.folder('gateways', 'Gateways');
    const keys: string[] = [];
    for (const [key, g] of uniqueKeys(r.items, g => g.name ?? 'gateway')) {
        keys.push(key);
        const p = `gateways.${key}`;
        const status = toStr(g.status);
        const loss = leadingNumber(g.loss);
        // With every probe lost the delay is meaningless; "~" means monitoring is off.
        const measured = loss !== undefined && loss < 100;
        await w.channel(p, toStr(g.name) || key);
        await w.state(`${p}.status`, text('Monitoring state'), status);
        await w.state(`${p}.statusText`, text('Status'), toStr(g.status_translated));
        const online = status === undefined ? undefined : !GATEWAY_DOWN.has(status);
        await w.state(`${p}.online`, indicator('Online', 'indicator.reachable'), online);
        await unreachable(w, p, online);
        await w.state(`${p}.address`, text('Gateway address'), toStr(g.address) !== '~' ? toStr(g.address) : undefined);
        await w.state(`${p}.monitorIp`, text('Monitor IP'), toStr(g.monitor) !== '~' ? toStr(g.monitor) : undefined);
        await w.state(`${p}.latency`, num('Latency', 'ms'), measured ? leadingNumber(g.delay) : undefined);
        await w.state(
            `${p}.latencyStdDev`,
            num('Latency standard deviation', 'ms'),
            measured ? leadingNumber(g.stddev) : undefined,
        );
        await w.state(`${p}.packetLoss`, percent('Packet loss'), loss);
    }
    await w.removeStale('gateways', keys);
}

// ---- services -----------------------------------------------------------------------------

/** Maps the object key of a service to the id OPNsense uses in service actions ("name" or "name/instance"). */
export type ServiceIndex = Map<string, { id: string; description?: string; locked: boolean }>;

/** Service list with running state; start/stop/restart buttons when control is allowed. */
export async function pollServices(ctx: FeatureContext, allowControl: boolean): Promise<ServiceIndex | undefined> {
    const { w } = ctx;
    const list = rowsOf(await ctx.fetch<T.SearchResult<T.Service>>('/api/core/service/search'));
    if (!list) {
        return undefined;
    }
    const index: ServiceIndex = new Map();
    await w.folder('services', 'Services');
    for (const [key, s] of uniqueKeys(
        list.filter(s => toStr(s.id)),
        s => s.id ?? 'service',
    )) {
        const locked = toBool(s.locked) === true;
        index.set(key, { id: s.id!, description: toStr(s.description), locked });
        const p = `services.${key}`;
        await w.channel(p, toStr(s.description) || s.id!);
        await w.state(`${p}.name`, text('Service name'), toStr(s.name));
        await w.state(`${p}.description`, text('Description'), toStr(s.description));
        await w.state(`${p}.running`, indicator('Running'), toBool(s.running));
        // Locked services (packet filter, configd, …) are essential: OPNsense only offers a restart for them.
        for (const [action, label] of [
            ['start', 'Start service'],
            ['stop', 'Stop service'],
            ['restart', 'Restart service'],
        ] as const) {
            if (allowControl && (!locked || action === 'restart')) {
                await w.defineState(`${p}.${action}`, button(label));
            } else if (w.has(`${p}.${action}`)) {
                await w.remove(`${p}.${action}`);
            }
        }
    }
    await w.removeStale('services', index.keys());
    return index;
}

// ---- DHCP, ARP and presence ----------------------------------------------------------------

/** A row of the presence list in the instance settings. */
export interface WatchedDevice {
    enabled: boolean;
    name: string;
    mac: string;
    interface: string;
}

/** Presence settings and state passed to {@link pollNetwork}. */
export interface PresenceOptions {
    watched: WatchedDevice[];
    trackAll: boolean;
    tracker: PresenceTracker;
    /**
     * Has the firewall ping an address; resolves true on a reply. Even a host that ignores pings answers the
     * firewall's ARP request, so the next ARP read shows it. Undefined = probing off.
     */
    probe?: (ip: string) => Promise<boolean>;
}

/** Probes per network poll; each takes a few seconds. */
export const MAX_PROBES_PER_POLL = 3;

/** What Wake-on-LAN needs: the OPNsense interface a MAC was last seen on. */
export type WakeIndex = Map<string, string>;

/** Maps interface id, description and device name (case-insensitive) to the OPNsense interface id. */
export function interfaceIdMap(list: T.InterfaceInfo[]): Map<string, string> {
    const m = new Map<string, string>();
    for (const i of list) {
        const id = toStr(i.identifier);
        if (!id) {
            continue;
        }
        for (const label of [i.identifier, i.description, i.device]) {
            if (typeof label === 'string' && label) {
                m.set(label.toLowerCase(), id);
            }
        }
    }
    return m;
}

/** Converts Dnsmasq or Kea lease rows into {@link Lease}s; Kea rows that are not active (state 0) are skipped. */
export function toLeases(rows: Array<T.DnsmasqLease | T.KeaLease>): Lease[] {
    const out: Lease[] = [];
    for (const r of rows) {
        const mac = normalizeMac(r.hwaddr);
        if (!mac) {
            continue;
        }
        if ('state' in r && r.state !== undefined && toNumber(r.state) !== 0) {
            continue;
        }
        const expire = toNumber(r.expire);
        const hostname = toStr(r.hostname);
        out.push({
            mac,
            ip: toStr(r.address) || undefined,
            // Dnsmasq reports "*" when the client sent no host name
            hostname: hostname && hostname !== '*' ? hostname : undefined,
            interface: toStr(r.if_name) || undefined,
            expires: expire ? expire * 1000 : undefined,
        });
    }
    return out;
}

/** An address pool with the interface it serves. */
interface Pool {
    interface: string;
    from: number;
    to: number;
}

/** Dnsmasq DHCP ranges ("range" type, IPv4) as pools. */
export function dnsmasqPools(rows: T.DnsmasqRange[]): Pool[] {
    const out: Pool[] = [];
    for (const r of rows) {
        const from = ipv4ToNumber(r.start_addr);
        const to = ipv4ToNumber(r.end_addr);
        const iface = toStr(r.interface);
        if (iface && from !== undefined && to !== undefined && from <= to && (r.domain_type ?? 'range') === 'range') {
            out.push({ interface: iface, from, to });
        }
    }
    return out;
}

/** Kea subnet pools ("10.0.0.100-10.0.0.199", one per line, or CIDR), mapped to the interface whose network holds them. */
export function keaPools(rows: T.KeaSubnet[], ifaces: T.InterfaceInfo[]): Pool[] {
    const out: Pool[] = [];
    const nets = ifaces
        .map(i => ({ id: toStr(i.identifier), ...splitCidr(i.addr4) }))
        .filter(n => n.id && n.address && n.prefix !== undefined)
        .map(n => {
            const size = 2 ** (32 - n.prefix!);
            const base = Math.floor(ipv4ToNumber(n.address)! / size) * size;
            return { id: n.id!, from: base, to: base + size - 1 };
        });
    for (const s of rows) {
        for (const line of (toStr(s.pools) ?? '').split(/[\n,]/)) {
            const range = line.trim();
            let from: number | undefined;
            let to: number | undefined;
            if (range.includes('-')) {
                [from, to] = range.split('-').map(x => ipv4ToNumber(x.trim()));
            } else if (range.includes('/')) {
                const c = splitCidr(range);
                const base = ipv4ToNumber(c.address);
                if (base !== undefined && c.prefix !== undefined) {
                    from = base;
                    to = base + 2 ** (32 - c.prefix) - 1;
                }
            }
            if (from === undefined || to === undefined || from > to) {
                continue;
            }
            const net = nets.find(n => from >= n.from && to <= n.to);
            if (net) {
                out.push({ interface: net.id, from, to });
            }
        }
    }
    return out;
}

/** Size of the pools per interface and how many active leases lie in them. */
export function poolUsage(pools: Pool[], leases: Lease[]): Map<string, { size: number; used: number }> {
    const out = new Map<string, { size: number; used: number }>();
    const usedIps = new Map<string, Set<number>>();
    for (const p of pools) {
        const u = out.get(p.interface) ?? { size: 0, used: 0 };
        u.size += p.to - p.from + 1;
        out.set(p.interface, u);
        const set = usedIps.get(p.interface) ?? new Set<number>();
        for (const l of leases) {
            const ip = ipv4ToNumber(l.ip);
            if (ip !== undefined && ip >= p.from && ip <= p.to) {
                set.add(ip);
            }
        }
        usedIps.set(p.interface, set);
    }
    for (const [iface, u] of out) {
        u.used = usedIps.get(iface)?.size ?? 0;
    }
    return out;
}

/** Pool size and utilization per interface, under `network.dhcp.<interface>`. */
async function writeDhcpPools(
    ctx: FeatureContext,
    usage: Map<string, { size: number; used: number }>,
    ifaces: T.InterfaceInfo[],
): Promise<void> {
    const { w } = ctx;
    const keys: string[] = [];
    for (const [iface, u] of usage) {
        if (!u.size) {
            continue;
        }
        const key = sanitizeId(iface);
        keys.push(key);
        const p = `network.dhcp.${key}`;
        await w.folder('network.dhcp', 'DHCP pools');
        await w.channel(p, `DHCP pool ${toStr(ifaces.find(i => i.identifier === iface)?.description) || iface}`);
        await w.state(`${p}.size`, num('Addresses in the pool'), u.size);
        await w.state(`${p}.used`, num('Active leases in the pool'), u.used);
        await w.state(`${p}.free`, num('Free addresses in the pool'), u.size - u.used);
        await w.state(`${p}.utilization`, percent('Pool utilization'), Math.round((u.used / u.size) * 1000) / 10);
    }
    if (keys.length) {
        await w.removeStale('network.dhcp', keys);
    } else if (w.has('network.dhcp')) {
        await w.remove('network.dhcp');
    }
}

/** DHCP leases (Dnsmasq and Kea) and ARP table: host summary, pools, presence devices and the Wake-on-LAN lookup. */
export async function pollNetwork(
    ctx: FeatureContext,
    opts: PresenceOptions,
): Promise<
    | {
          wake: WakeIndex;
          sightings: Sighting[];
          ifaceIds: Map<string, string>;
          /** ARP and leases both answered: the host list and Wake-on-LAN lookup are complete */
          hostsKnown: boolean;
          /** the interface list answered (or is not offered): ifaceIds is complete */
          ifacesKnown: boolean;
      }
    | undefined
> {
    const { w } = ctx;
    const dnsmasq = rowsOf(await ctx.fetch<T.SearchResult<T.DnsmasqLease>>('/api/dnsmasq/leases/search'));
    const kea = rowsOf(await ctx.fetch<T.SearchResult<T.KeaLease>>('/api/kea/leases4/search'));
    let arp = rowsOf(await ctx.fetch<T.SearchResult<T.ArpEntry>>('/api/diagnostics/interface/search_arp'));
    if (!dnsmasq && !kea && !arp) {
        return undefined;
    }
    const leases = toLeases([...(dnsmasq ?? []), ...(kea ?? [])]);
    /** Rows of a search, [] when the firewall does not offer it, undefined when the query failed this time. */
    const unlessFailed = <R>(rows: R[] | undefined, path: string): R[] | undefined =>
        rows ?? (ctx.notOffered(path) ? [] : undefined);
    // A failed lease query leaves the count and the pools unknown: they keep their last values.
    const leasesKnown =
        !!unlessFailed(dnsmasq, '/api/dnsmasq/leases/search') && !!unlessFailed(kea, '/api/kea/leases4/search');
    // ARP names the device (vtnet0), Wake-on-LAN and the pools need the interface id (lan)
    const ifacesPath = '/api/interfaces/overview/interfaces_info';
    const ifaceRows = rowsOf(await ctx.fetch<T.SearchResult<T.InterfaceInfo>>(ifacesPath));
    const ifaces = ifaceRows ?? [];
    const ifaceIds = interfaceIdMap(ifaces);
    const deviceIds = new Map<string, string>(
        ifaces.filter(i => i.device && i.identifier).map(i => [i.device!, i.identifier!]),
    );
    let sightings = collectSightings(leases, arp ?? [], deviceIds);

    // A quiet device loses its ARP entry although it is still there. Before the grace period runs out,
    // probe it: if it is present, the firewall learns its MAC again and it does not flap to "away".
    if (opts.probe) {
        const candidates = opts.watched
            .filter(d => d.enabled && !sightings.get(d.mac)?.online && opts.tracker.inGrace(d.mac, ctx.now))
            .map(d => ({ mac: d.mac, ip: sightings.get(d.mac)?.ip ?? opts.tracker.ipOf(d.mac) }))
            .filter((c): c is { mac: string; ip: string } => !!c.ip)
            // least recently probed first, so with more candidates than probes every device gets its turn
            .sort((a, b) => opts.tracker.probedAt(a.mac) - opts.tracker.probedAt(b.mac))
            .slice(0, MAX_PROBES_PER_POLL);
        const replied = new Set<string>();
        for (const c of candidates) {
            opts.tracker.noteProbe(c.mac, ctx.now);
            if (await opts.probe(c.ip)) {
                replied.add(c.mac);
            }
        }
        if (candidates.length) {
            const again = rowsOf(await ctx.fetch<T.SearchResult<T.ArpEntry>>('/api/diagnostics/interface/search_arp'));
            if (again) {
                arp = again;
            }
            sightings = collectSightings(leases, arp ?? [], deviceIds);
            for (const mac of replied) {
                const ip = candidates.find(c => c.mac === mac)?.ip;
                // the address may have passed to another device: then the answer came from that one
                if ([...sightings.values()].some(o => o.mac !== mac && o.online && o.ip === ip)) {
                    continue;
                }
                const s = sightings.get(mac) ?? { mac, online: false, ip };
                s.online = true;
                sightings.set(mac, s);
            }
        }
    }
    for (const s of sightings.values()) {
        opts.tracker.noteIp(s.mac, s.ip);
    }
    const all = [...sightings.values()].sort((a, b) => a.mac.localeCompare(b.mac));

    await w.folder('network', 'Network');
    if ((dnsmasq || kea) && leasesKnown) {
        await w.state('network.leaseCount', num('DHCP leases'), leases.length);
        const rangesPath = '/api/dnsmasq/settings/search_range';
        const subnetsPath = '/api/kea/dhcpv4/search_subnet';
        const ranges = dnsmasq
            ? unlessFailed(rowsOf(await ctx.fetch<T.SearchResult<T.DnsmasqRange>>(rangesPath)), rangesPath)
            : [];
        const subnets = kea
            ? unlessFailed(rowsOf(await ctx.fetch<T.SearchResult<T.KeaSubnet>>(subnetsPath)), subnetsPath)
            : [];
        // Kea pools are mapped to interfaces by their networks. Pools that could not be read are not removed.
        if (ranges && subnets && (!kea || unlessFailed(ifaceRows, ifacesPath))) {
            const pools = [...dnsmasqPools(ranges), ...keaPools(subnets, ifaces)];
            await writeDhcpPools(ctx, poolUsage(pools, leases), ifaces);
        }
    }
    // without an ARP table every host would appear offline: keep the last values
    if (arp) {
        await w.state('network.arpCount', num('ARP table entries'), arp.filter(a => !a.permanent).length);
        await w.state('network.onlineCount', num('Hosts online'), all.filter(s => s.online).length);
        // the host list also names hosts by their leases: a failed lease query would drop and rename hosts
        if (leasesKnown) {
            await w.state('network.hosts', json('Known hosts (JSON)'), JSON.stringify(all));
        }
    }

    const wake: WakeIndex = new Map();
    for (const s of all) {
        if (s.interface) {
            wake.set(s.mac, s.interface);
        }
    }

    // Watched devices first (their name and interface come from the configuration), then every other host if asked.
    const devices = new Map<string, { name: string; interface: string; keepUserName: boolean }>();
    for (const d of opts.watched) {
        if (d.enabled) {
            devices.set(d.mac, { name: d.name, interface: d.interface, keepUserName: false });
        }
    }
    if (opts.trackAll) {
        for (const s of all) {
            if (!devices.has(s.mac) && !opts.watched.some(d => d.mac === s.mac)) {
                devices.set(s.mac, { name: s.hostname || s.mac, interface: '', keepUserName: true });
            }
        }
        // hosts gone from both DHCP and ARP: keep updating them, so they turn absent after the grace period
        for (const mac of opts.tracker.known()) {
            if (!devices.has(mac) && !opts.watched.some(d => d.mac === mac)) {
                devices.set(mac, { name: mac, interface: '', keepUserName: true });
            }
        }
    }
    if (devices.size) {
        await w.folder('devices', 'Devices');
    }
    for (const [mac, d] of devices) {
        const s = sightings.get(mac);
        const iface = (d.interface && (ifaceIds.get(d.interface.toLowerCase()) ?? d.interface)) || s?.interface || '';
        if (iface) {
            wake.set(mac, iface);
        }
        const p = `devices.${macId(mac)}`;
        await w.device(p, d.name, { mac }, d.keepUserName);
        // without an ARP table (the query failed) nobody can be confirmed away: leave presence as it was
        const { present, lastSeen } = arp
            ? opts.tracker.update(mac, !!s?.online, ctx.now)
            : { present: undefined, lastSeen: undefined };
        await w.state(`${p}.present`, indicator('Present', 'indicator.reachable'), present);
        await unreachable(w, p, present);
        await w.state(`${p}.lastSeen`, { name: 'Last seen', type: 'number', role: 'date' }, lastSeen);
        await w.state(`${p}.mac`, { name: 'MAC address', type: 'string', role: 'info.mac' }, mac);
        await w.state(`${p}.ip`, { name: 'IP address', type: 'string', role: 'info.ip' }, s?.ip);
        await w.state(`${p}.hostname`, text('Host name'), s?.hostname);
        await w.state(`${p}.interface`, text('Interface'), iface || undefined);
        await w.state(`${p}.leaseEnds`, { name: 'Lease ends', type: 'number', role: 'date' }, s?.leaseEnds);
        await w.defineState(`${p}.wake`, button('Wake-on-LAN'));
    }
    return {
        wake,
        sightings: all,
        ifaceIds,
        hostsKnown: !!unlessFailed(arp, '/api/diagnostics/interface/search_arp') && leasesKnown,
        ifacesKnown: !!unlessFailed(ifaceRows, ifacesPath),
    };
}

/** MACs of configured devices; anything else under `devices` was removed from the list (or auto-tracked). */
export function configuredMacs(watched: WatchedDevice[]): Set<string> {
    return new Set(watched.map(d => d.mac));
}

/** Validates the presence list from the configuration: drops rows without a valid MAC and duplicates. */
export function parseWatched(rows: unknown): WatchedDevice[] {
    if (!Array.isArray(rows)) {
        return [];
    }
    const out: WatchedDevice[] = [];
    for (const r of rows as Array<Record<string, unknown>>) {
        const mac = normalizeMac(r?.mac);
        if (!mac || out.some(d => d.mac === mac)) {
            continue;
        }
        out.push({
            enabled: r.enabled !== false,
            name: toStr(r.name)?.trim() || mac,
            mac,
            interface: toStr(r.interface)?.trim() ?? '',
        });
    }
    return out;
}

// ---- VPN ------------------------------------------------------------------------------------

/** OpenVPN instances and their clients, WireGuard instances and peers, IPsec tunnels. */
export async function pollVpn(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const ovpn = rowsOf(await ctx.fetch<T.SearchResult<T.OpenVpnSession>>('/api/openvpn/service/search_sessions'));
    const wg = rowsOf(await ctx.fetch<T.SearchResult<T.WireGuardRow>>('/api/wireguard/service/show'));
    const ipsec = rowsOf(await ctx.fetch<T.SearchResult<T.IpsecPhase1>>('/api/ipsec/sessions/search_phase1'));

    const any = [ovpn, wg, ipsec].some(l => l && l.length > 0);
    if (!any && !w.has('vpn')) {
        return;
    }
    await w.folder('vpn', 'VPN');
    if (ovpn) {
        await writeOpenVpn(ctx, ovpn);
    }
    if (wg) {
        await writeWireGuard(ctx, wg);
    }
    if (ipsec) {
        await writeIpsec(ctx, ipsec);
    }
}

/** Instance id of an OpenVPN session row: client rows of a server carry "<id>_<real address>". */
function ovpnInstance(r: T.OpenVpnSession): string {
    const id = toStr(r.id) ?? '';
    return r.is_client ? id.split('_')[0] : id;
}

async function writeOpenVpn(ctx: FeatureContext, rows: T.OpenVpnSession[]): Promise<void> {
    const { w } = ctx;
    await w.folder('vpn.openvpn', 'OpenVPN');
    const serverRows = rows.filter(r => r.type === 'server');
    const clientRows = rows.filter(r => r.type === 'client');

    await w.folder('vpn.openvpn.servers', 'Servers');
    const serverKeys: string[] = [];
    for (const id of [...new Set(serverRows.map(ovpnInstance))].filter(Boolean)) {
        const key = sanitizeId(`server${id}`);
        serverKeys.push(key);
        const p = `vpn.openvpn.servers.${key}`;
        const mine = serverRows.filter(r => ovpnInstance(r) === id);
        const clients = mine.filter(r => r.is_client);
        const head = mine[0];
        await w.channel(p, toStr(head.description) || key);
        await w.state(`${p}.description`, text('Description'), toStr(head.description));
        // a configured but stopped server is listed without a status
        await w.state(`${p}.running`, indicator('Running'), !!toStr(head.status));
        await w.state(`${p}.clientCount`, num('Connected clients'), clients.length);
        await w.state(
            `${p}.clients`,
            json('Connected clients (JSON)'),
            JSON.stringify(
                clients.map(c => ({
                    commonName: toStr(c.common_name),
                    user: toStr(c.username) && c.username !== 'UNDEF' ? c.username : undefined,
                    remoteHost: toStr(c.real_address),
                    virtualAddress: toStr(c.virtual_address),
                    bytesReceived: toNumber(c.bytes_received),
                    bytesSent: toNumber(c.bytes_sent),
                    connectedSince: toStr(c.connected_since),
                })),
            ),
        );
    }
    await w.removeStale('vpn.openvpn.servers', serverKeys);

    await w.folder('vpn.openvpn.clients', 'Clients');
    const clientKeys: string[] = [];
    for (const c of clientRows) {
        const id = toStr(c.id);
        if (!id) {
            continue;
        }
        const key = sanitizeId(`client${id}`);
        clientKeys.push(key);
        const p = `vpn.openvpn.clients.${key}`;
        const status = toStr(c.status);
        await w.channel(p, toStr(c.description) || key);
        await w.state(`${p}.description`, text('Description'), toStr(c.description));
        await w.state(`${p}.state`, text('State'), status ?? 'stopped');
        await w.state(`${p}.connected`, indicator('Connected', 'indicator.reachable'), status === 'connected');
        await unreachable(w, p, status === 'connected');
        await w.state(`${p}.connectedSince`, text('Connected since'), toStr(c.connected_since));
        await w.state(`${p}.virtualAddress`, text('Tunnel address'), toStr(c.virtual_address) || undefined);
        await w.state(`${p}.remoteHost`, text('Remote host'), toStr(c.real_address) || undefined);
        await w.state(`${p}.rxBytes`, num('Received', 'B'), toNumber(c.bytes_received));
        await w.state(`${p}.txBytes`, num('Sent', 'B'), toNumber(c.bytes_sent));
    }
    await w.removeStale('vpn.openvpn.clients', clientKeys);
}

async function writeWireGuard(ctx: FeatureContext, rows: T.WireGuardRow[]): Promise<void> {
    const { w } = ctx;
    await w.folder('vpn.wireguard', 'WireGuard');
    const instances = rows.filter(r => r.type === 'interface');
    const keys: string[] = [];
    for (const [key, t] of uniqueKeys(instances, t => t.ifname ?? t.name ?? t.if ?? 'tunnel')) {
        keys.push(key);
        const p = `vpn.wireguard.${key}`;
        const peers = rows.filter(r => r.type === 'peer' && r.if === t.if);
        await w.channel(p, toStr(t.name) || key);
        await w.state(`${p}.device`, text('Device'), toStr(t.if));
        await w.state(`${p}.up`, indicator('Tunnel up'), t.status === undefined ? undefined : t.status === 'up');
        await w.state(
            `${p}.listenPort`,
            { name: 'Listen port', type: 'number', role: 'value' },
            toNumber(t['listen-port']),
        );
        await w.state(`${p}.peerCount`, num('Peers'), peers.length);
        await w.state(
            `${p}.connectedPeers`,
            num('Peers online'),
            peers.filter(x => x['peer-status'] === 'online').length,
        );
        await w.folder(`${p}.peers`, 'Peers');
        const peerKeys: string[] = [];
        // The public key is the only stable identity of a peer; its first 16 characters are unique in practice.
        for (const [pk, peer] of uniqueKeys(peers, x => (x['public-key'] ?? 'peer').slice(0, 16))) {
            peerKeys.push(pk);
            const pp = `${p}.peers.${pk}`;
            const hs = toNumber(peer['latest-handshake']);
            await w.channel(pp, toStr(peer.name) || toStr(peer['public-key']) || pk);
            await w.state(`${pp}.name`, text('Name'), toStr(peer.name));
            await w.state(`${pp}.publicKey`, text('Public key'), toStr(peer['public-key']));
            await w.state(`${pp}.endpoint`, text('Endpoint'), toStr(peer.endpoint) || undefined);
            await w.state(`${pp}.allowedIps`, text('Allowed IPs'), toStr(peer['allowed-ips']));
            // OPNsense calls a peer online while its last handshake is recent
            const online = peer['peer-status'] === undefined ? undefined : peer['peer-status'] === 'online';
            await w.state(`${pp}.connected`, indicator('Connected (recent handshake)', 'indicator.reachable'), online);
            await unreachable(w, pp, online);
            await w.state(
                `${pp}.latestHandshake`,
                { name: 'Latest handshake', type: 'number', role: 'date' },
                hs ? hs * 1000 : undefined,
            );
            await w.state(`${pp}.rxBytes`, num('Received', 'B'), toNumber(peer['transfer-rx']));
            await w.state(`${pp}.txBytes`, num('Sent', 'B'), toNumber(peer['transfer-tx']));
        }
        await w.removeStale(`${p}.peers`, peerKeys);
    }
    await w.removeStale('vpn.wireguard', keys);
}

async function writeIpsec(ctx: FeatureContext, rows: T.IpsecPhase1[]): Promise<void> {
    const { w } = ctx;
    await w.folder('vpn.ipsec', 'IPsec');
    const keys: string[] = [];
    for (const [key, t] of uniqueKeys(rows, t => t.name ?? 'tunnel')) {
        keys.push(key);
        const p = `vpn.ipsec.${key}`;
        const installed = toNumber(t['install-time']);
        await w.channel(p, toStr(t.phase1desc) || toStr(t.name) || key);
        await w.state(`${p}.description`, text('Description'), toStr(t.phase1desc) ?? undefined);
        await w.state(`${p}.connected`, indicator('Connected', 'indicator.reachable'), toBool(t.connected));
        await unreachable(w, p, toBool(t.connected));
        await w.state(`${p}.localAddress`, text('Local address'), toStr(t['local-addrs']));
        await w.state(`${p}.remoteAddress`, text('Remote gateway'), toStr(t['remote-addrs']));
        await w.state(`${p}.version`, text('IKE version'), toStr(t.version));
        await w.state(`${p}.installedFor`, num('Child SA installed for', 's'), t.connected ? installed : undefined);
        await w.state(`${p}.rxBytes`, num('Received (current SAs)', 'B'), toNumber(t['bytes-in']));
        await w.state(`${p}.txBytes`, num('Sent (current SAs)', 'B'), toNumber(t['bytes-out']));
    }
    await w.removeStale('vpn.ipsec', keys);
}

// ---- CARP -----------------------------------------------------------------------------------

/** CARP: global switches and per-VIP master/backup status. Skipped when the firewall has no CARP VIPs. */
export async function pollCarp(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const st = await ctx.fetch<T.VipStatus>('/api/diagnostics/interface/get_vip_status');
    if (!st) {
        return;
    }
    const vips = Array.isArray(st.rows) ? st.rows.filter(v => v?.mode === 'carp') : [];
    if (!vips.length && !w.has('carp')) {
        return; // no CARP on this firewall: keep the tree clean
    }
    await w.channel('carp', 'CARP (high availability)');
    if (st.carp) {
        await w.state('carp.enabled', toggle('CARP enabled', 'switch.enable'), toBool(st.carp.allow));
        await w.state('carp.maintenanceMode', toggle('Persistent maintenance mode'), toBool(st.carp.maintenancemode));
        await w.state('carp.demotion', num('Demotion level'), toNumber(st.carp.demotion));
    }
    await w.folder('carp.vips', 'CARP virtual IPs');
    const keys: string[] = [];
    for (const [key, v] of uniqueKeys(vips, v => `${v.interface ?? 'if'}_vhid${v.vhid ?? ''}`)) {
        keys.push(key);
        const p = `carp.vips.${key}`;
        const status = toStr(v.status);
        await w.channel(p, `${v.subnet ?? ''} (VHID ${v.vhid ?? '?'})`);
        await w.state(`${p}.address`, text('Virtual IP'), toStr(v.subnet));
        await w.state(`${p}.interface`, text('Interface'), toStr(v.interface));
        await w.state(`${p}.vhid`, num('VHID'), toNumber(v.vhid));
        await w.state(`${p}.status`, text('CARP status'), status);
        await w.state(
            `${p}.master`,
            indicator('This node is master'),
            status === undefined ? undefined : /^master$/i.test(status),
        );
    }
    await w.removeStale('carp.vips', keys);
}

// ---- firewall -------------------------------------------------------------------------------

/** True when the rule description contains the filter text (case-insensitive); an empty filter matches all. */
export function ruleMatches(rule: T.FirewallRule, filter: string): boolean {
    if (!filter) {
        return true;
    }
    return (rule.description ?? '').toLowerCase().includes(filter.toLowerCase());
}

/** Object key of a rule: its UUID without dashes (stable across edits and reordering). */
export function ruleKey(uuid: string): string {
    return sanitizeId(uuid.replace(/-/g, ''));
}

/**
 * Firewall rules that can be changed through the API (not automatic or legacy ones). `enabled` is a switch when
 * switching is allowed, otherwise a read-only indicator.
 */
export async function pollFirewallRules(
    ctx: FeatureContext,
    filter: string,
    switching = false,
): Promise<Map<string, string> | undefined> {
    const { w } = ctx;
    const rules = rowsOf(await ctx.fetch<T.SearchResult<T.FirewallRule>>('/api/firewall/filter/search_rule'));
    if (!rules) {
        return undefined;
    }
    await w.folder('firewall', 'Firewall');
    await w.folder('firewall.rules', 'Rules');
    const index = new Map<string, string>();
    for (const r of rules) {
        const uuid = toStr(r.uuid);
        if (!uuid || r.legacy || r.is_automatic || !ruleMatches(r, filter)) {
            continue;
        }
        const key = ruleKey(uuid);
        index.set(key, uuid);
        const p = `firewall.rules.${key}`;
        await w.channel(p, toStr(r.description) || `Rule ${uuid}`);
        await w.state(`${p}.uuid`, text('Rule UUID'), uuid);
        await w.state(`${p}.description`, text('Description'), toStr(r.description));
        await w.state(`${p}.interface`, text('Interface'), toStr(r['%interface']) || toStr(r.interface));
        await w.state(`${p}.action`, text('Action'), toStr(r.action));
        await w.state(`${p}.direction`, text('Direction'), toStr(r.direction));
        await w.state(
            `${p}.enabled`,
            switching ? toggle('Rule enabled', 'switch.enable') : { ...indicator('Rule enabled'), write: false },
            toBool(r.enabled) ?? true,
        );
    }
    await w.removeStale('firewall.rules', index.keys());
    return index;
}

/** User-defined firewall aliases (not the internal or external ones) and their entries. */
export async function pollFirewallAliases(ctx: FeatureContext): Promise<void> {
    const { w } = ctx;
    const aliases = rowsOf(await ctx.fetch<T.SearchResult<T.FirewallAlias>>('/api/firewall/alias/search_item'));
    if (!aliases) {
        return;
    }
    await w.folder('firewall', 'Firewall');
    await w.folder('firewall.aliases', 'Aliases');
    const keys: string[] = [];
    const own = aliases.filter(a => toStr(a.name) && a.type !== 'internal' && a.type !== 'external');
    for (const [key, a] of uniqueKeys(own, a => a.name ?? 'alias')) {
        keys.push(key);
        const p = `firewall.aliases.${key}`;
        const entries = (toStr(a.content) ?? '')
            .split('\n')
            .map(s => s.trim())
            .filter(Boolean);
        await w.channel(p, toStr(a.description) || toStr(a.name) || key);
        await w.state(`${p}.name`, text('Alias name'), toStr(a.name));
        await w.state(`${p}.type`, text('Type'), toStr(a.type));
        await w.state(`${p}.description`, text('Description'), toStr(a.description));
        await w.state(`${p}.enabled`, indicator('Enabled'), toBool(a.enabled));
        await w.state(`${p}.entries`, json('Entries (JSON array)'), JSON.stringify(entries));
        await w.state(`${p}.entryCount`, num('Entries'), entries.length);
        await w.state(`${p}.resolvedCount`, num('Addresses in the firewall table'), toNumber(a.current_items));
    }
    await w.removeStale('firewall.aliases', keys);
}
