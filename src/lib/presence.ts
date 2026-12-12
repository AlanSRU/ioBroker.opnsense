import type { ArpEntry } from './types';
import { normalizeMac } from './util';

/** A DHCP lease in backend-neutral form (Dnsmasq and Kea report different shapes). */
export interface Lease {
    mac: string;
    ip?: string;
    hostname?: string;
    /** OPNsense interface id (lan, opt1, …) */
    interface?: string;
    /** Lease end in epoch milliseconds */
    expires?: number;
}

/** What the firewall currently knows about one MAC address. */
export interface Sighting {
    mac: string;
    ip?: string;
    hostname?: string;
    /** OPNsense interface id (lan, opt1, …) when known; needed for Wake-on-LAN. */
    interface?: string;
    /** Lease end in epoch milliseconds */
    leaseEnds?: number;
    /** Has a live entry in the firewall's ARP table right now. */
    online: boolean;
}

/**
 * Merges DHCP leases and the ARP table into one record per MAC. A host counts as online when it
 * has an ARP entry that is neither permanent (the firewall's own interfaces) nor expired.
 *
 * @param leases - DHCP leases of all backends
 * @param arp - rows of the ARP table
 * @param deviceIds - interface device (vtnet0, igb1, …) → OPNsense interface id, for ARP entries
 */
export function collectSightings(
    leases: Lease[],
    arp: ArpEntry[],
    deviceIds: Map<string, string> = new Map(),
): Map<string, Sighting> {
    const out = new Map<string, Sighting>();
    for (const l of leases) {
        const s: Sighting = out.get(l.mac) ?? { mac: l.mac, online: false };
        s.ip ??= l.ip;
        s.hostname ??= l.hostname;
        s.interface ??= l.interface;
        s.leaseEnds ??= l.expires;
        out.set(l.mac, s);
    }
    for (const a of arp) {
        const mac = normalizeMac(a.mac);
        if (!mac || a.permanent || a.expired) {
            continue;
        }
        const s: Sighting = out.get(mac) ?? { mac, online: false };
        s.online = true;
        s.ip = a.ip || s.ip;
        if (a.intf) {
            s.interface ??= deviceIds.get(a.intf);
        }
        if (a.hostname && a.hostname !== '?') {
            s.hostname ??= a.hostname;
        }
        out.set(mac, s);
    }
    return out;
}

/**
 * Debounces presence: a device stays present for `graceMs` after it was last seen, so a phone
 * that drops off Wi-Fi for a minute is not reported as leaving.
 */
export class PresenceTracker {
    private readonly lastSeen = new Map<string, number>();
    private readonly lastIp = new Map<string, string>();
    private readonly lastProbe = new Map<string, number>();

    /** @param graceMs - how long a device stays present after it was last seen */
    public constructor(private readonly graceMs: number) {}

    /** Restores a last-seen time from a previous run so a restart does not flip everyone to absent. */
    public seed(mac: string, lastSeen: number, ip?: string): void {
        if (Number.isFinite(lastSeen) && lastSeen > 0 && !this.lastSeen.has(mac)) {
            this.lastSeen.set(mac, lastSeen);
        }
        if (ip && !this.lastIp.has(mac)) {
            this.lastIp.set(mac, ip);
        }
    }

    /** Remembers the address a device was last seen with, so it can be probed after its ARP entry is gone. */
    public noteIp(mac: string, ip: string | undefined): void {
        if (ip) {
            this.lastIp.set(mac, ip);
        }
    }

    /** Every device seen so far (or restored from a previous run). */
    public known(): string[] {
        return [...this.lastSeen.keys()];
    }

    /** Remembers when a device was probed, so the next poll probes the others first. */
    public noteProbe(mac: string, now: number): void {
        this.lastProbe.set(mac, now);
    }

    /** When a device was last probed; 0 if never. */
    public probedAt(mac: string): number {
        return this.lastProbe.get(mac) ?? 0;
    }

    /** Last known address of a device. */
    public ipOf(mac: string): string | undefined {
        return this.lastIp.get(mac);
    }

    /** Present only thanks to the grace period: seen before, not seen at `now`. */
    public inGrace(mac: string, now: number): boolean {
        const seen = this.lastSeen.get(mac);
        return seen !== undefined && seen < now && now - seen <= this.graceMs;
    }

    /** Records a poll result and returns the debounced presence. */
    public update(mac: string, onlineNow: boolean, now: number): { present: boolean; lastSeen: number | undefined } {
        if (onlineNow) {
            this.lastSeen.set(mac, now);
        }
        const seen = this.lastSeen.get(mac);
        return { present: seen !== undefined && now - seen <= this.graceMs, lastSeen: seen };
    }
}
