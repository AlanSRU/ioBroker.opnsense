// Response models of the OPNsense API, limited to the fields this adapter reads. Field names are the ones
// OPNsense 26.7 returns (captured from a live firewall). Every field is optional because other versions,
// backends and plugins omit some, and the adapter must cope with that rather than write placeholders.
// OPNsense reports most numbers as strings; the pollers convert them.

/** Envelope of every `search…` endpoint (bootgrid format). */
export interface SearchResult<R> {
    total?: number;
    rowCount?: number;
    rows?: R[];
}

/** GET /api/core/firmware/status */
export interface FirmwareStatus {
    /** "none" (no check yet / up to date), "update", "upgrade", "error" */
    status?: string;
    status_msg?: string;
    status_reboot?: string;
    last_check?: string;
    product_version?: string;
    product?: {
        product_name?: string;
        product_version?: string;
        product_latest?: string;
        product_nickname?: string;
        product_series?: string;
    };
    upgrade_packages?: Array<{ name?: string; current_version?: string; new_version?: string }>;
}

/** GET /api/diagnostics/system/system_information */
export interface SystemInformation {
    name?: string;
    versions?: string[];
}

/** GET /api/diagnostics/system/system_time */
export interface SystemTime {
    uptime?: string;
    datetime?: string;
    boottime?: string;
    loadavg?: string;
}

/** GET /api/diagnostics/system/system_resources */
export interface SystemResources {
    memory?: { total?: string | number; used?: string | number };
}

/** GET /api/diagnostics/system/system_disk */
export interface SystemDisk {
    devices?: Array<{ device?: string; type?: string; mountpoint?: string; used_pct?: number | string }>;
}

/** GET /api/diagnostics/system/system_swap */
export interface SystemSwap {
    swap?: Array<{ device?: string; total?: string | number; used?: string | number }>;
}

/** GET /api/diagnostics/system/system_mbuf */
export interface SystemMbuf {
    'mbuf-statistics'?: { 'mbuf-current'?: number; 'mbuf-total'?: number; 'mbuf-max'?: number };
}

/** GET /api/diagnostics/system/system_temperature (one item) */
export interface Temperature {
    device?: string;
    device_seq?: string | number;
    temperature?: string | number;
    type?: string;
    type_translated?: string;
}

/** GET /api/diagnostics/activity/get_activity */
export interface Activity {
    headers?: string[];
}

/** GET /api/interfaces/overview/interfaces_info (one row) */
export interface InterfaceInfo {
    identifier?: string;
    description?: string;
    device?: string;
    enabled?: boolean;
    status?: string;
    macaddr?: string;
    mtu?: string;
    media?: string;
    link_type?: string;
    addr4?: string;
    addr6?: string;
    ipv6?: Array<{ ipaddr?: string; 'link-local'?: boolean }>;
    gateways?: string[];
    vlan_tag?: string | null;
}

/** GET /api/diagnostics/traffic/interface → interfaces.<identifier> */
export interface InterfaceTraffic {
    device?: string;
    name?: string;
    'line rate'?: string;
    'packets received'?: string;
    'packets transmitted'?: string;
    'bytes received'?: string;
    'bytes transmitted'?: string;
    'input errors'?: string;
    'output errors'?: string;
    collisions?: string;
}

/** GET /api/routes/gateway/status (one item) */
export interface GatewayStatus {
    name?: string;
    address?: string;
    /** dpinger state: "none" (fine), "loss", "delay", "delay+loss", "down", "force_down" */
    status?: string;
    status_translated?: string;
    /** "12.0 %" or "~" */
    loss?: string;
    /** "0.5 ms" or "~" */
    delay?: string;
    stddev?: string;
    monitor?: string;
}

/** GET /api/core/service/search (one row) */
export interface Service {
    id?: string;
    name?: string;
    description?: string;
    locked?: number;
    running?: number;
}

/** GET /api/dnsmasq/leases/search (one row) */
export interface DnsmasqLease {
    expire?: number;
    hwaddr?: string;
    address?: string;
    hostname?: string;
    if?: string;
    if_descr?: string;
    if_name?: string;
}

/** GET /api/kea/leases4/search (one row) */
export interface KeaLease {
    address?: string;
    hwaddr?: string;
    hostname?: string;
    expire?: number | string;
    state?: string | number;
    if?: string;
    if_descr?: string;
    if_name?: string;
}

/** GET /api/dnsmasq/settings/search_range (one row) */
export interface DnsmasqRange {
    uuid?: string;
    interface?: string;
    start_addr?: string;
    end_addr?: string;
    domain_type?: string;
}

/** GET /api/kea/dhcpv4/search_subnet (one row) */
export interface KeaSubnet {
    uuid?: string;
    subnet?: string;
    pools?: string;
    description?: string;
}

/** GET /api/diagnostics/interface/search_arp (one row) */
export interface ArpEntry {
    mac?: string;
    ip?: string;
    intf?: string;
    intf_description?: string;
    expired?: boolean;
    expires?: number;
    permanent?: boolean;
    hostname?: string;
    manufacturer?: string;
}

/** GET /api/diagnostics/interface/get_vip_status */
export interface VipStatus {
    rows?: Array<{
        interface?: string;
        vhid?: string;
        subnet?: string;
        mode?: string;
        status?: string;
    }>;
    carp?: {
        demotion?: string;
        allow?: string;
        maintenancemode?: boolean;
        status_msg?: string;
    };
}

/** GET /api/openvpn/service/search_sessions (one row) */
export interface OpenVpnSession {
    id?: string;
    /** "server" or "client" */
    type?: string;
    description?: string;
    status?: string | null;
    is_client?: boolean | null;
    common_name?: string | null;
    username?: string | null;
    real_address?: string | null;
    virtual_address?: string | null;
    bytes_received?: string | number | null;
    bytes_sent?: string | number | null;
    connected_since?: string | null;
    timestamp?: number | null;
    service_id?: string | null;
}

/** GET /api/wireguard/service/show (one row: an interface or one of its peers) */
export interface WireGuardRow {
    if?: string;
    /** "interface" or "peer" */
    type?: string;
    name?: string;
    ifname?: string;
    'public-key'?: string;
    'listen-port'?: string;
    status?: string;
    endpoint?: string;
    'allowed-ips'?: string;
    'latest-handshake'?: number | null;
    'transfer-rx'?: number | string;
    'transfer-tx'?: number | string;
    'peer-status'?: string;
}

/** GET /api/ipsec/sessions/search_phase1 (one row) */
export interface IpsecPhase1 {
    name?: string;
    ikeid?: string;
    phase1desc?: string | null;
    connected?: boolean;
    'local-addrs'?: string;
    'remote-addrs'?: string;
    version?: string;
    'bytes-in'?: number;
    'bytes-out'?: number;
    'install-time'?: number | null;
}

/** GET /api/firewall/filter/search_rule (one row) */
export interface FirewallRule {
    uuid?: string;
    enabled?: string;
    action?: string;
    interface?: string;
    '%interface'?: string;
    direction?: string;
    description?: string;
    sequence?: string;
    /** Rules generated by the system or from the legacy rule set; not changeable through this API. */
    legacy?: boolean;
    is_automatic?: boolean;
}

/** GET /api/firewall/alias/search_item (one row) */
export interface FirewallAlias {
    uuid?: string;
    enabled?: string;
    name?: string;
    type?: string;
    description?: string;
    content?: string;
    current_items?: string;
}

/** GET /api/firewall/alias_util/list/<alias> */
export interface AliasEntries {
    rows?: Array<{ ip?: string }>;
}

/** GET /api/diagnostics/ping/search_jobs (one row) */
export interface PingJob {
    id?: string;
    hostname?: string;
    description?: string;
    status?: string;
    send?: number;
    received?: number;
}
