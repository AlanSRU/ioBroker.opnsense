/** Replaces everything outside `[A-Za-z0-9_-]` so a value from the firewall is safe as an object id segment. */
export function sanitizeId(raw: string): string {
    const id = raw
        .trim()
        .replace(/[^A-Za-z0-9_-]+/g, '_')
        .replace(/^_+|_+$/g, '');
    return id || '_';
}

/** Lower-case MAC with colons, or '' when the input is not a MAC address. */
export function normalizeMac(raw: unknown): string {
    if (typeof raw !== 'string') {
        return '';
    }
    const hex = raw.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
    if (hex.length !== 12) {
        return '';
    }
    return hex.match(/.{2}/g)!.join(':');
}

/** Object id segment for a MAC address: `aa_bb_cc_dd_ee_ff`. */
export function macId(mac: string): string {
    return mac.replace(/:/g, '_');
}

/**
 * Strict number conversion: `null`, `undefined`, blank strings, booleans and non-finite values
 * are "not reported" (undefined), never 0. Numeric strings are accepted because OPNsense
 * reports most numbers (counters, MTU, memory) as strings.
 */
export function toNumber(v: unknown): number | undefined {
    if (typeof v === 'number') {
        return Number.isFinite(v) ? v : undefined;
    }
    if (typeof v === 'string' && v.trim() !== '') {
        const n = Number(v);
        return Number.isFinite(n) ? n : undefined;
    }
    return undefined;
}

/**
 * Number at the start of a value with a unit, as the gateway status reports it ("0.5 ms", "12.0 %").
 * "~" (no measurement) and anything without a leading number give undefined.
 */
export function leadingNumber(v: unknown): number | undefined {
    if (typeof v === 'number') {
        return Number.isFinite(v) ? v : undefined;
    }
    if (typeof v !== 'string') {
        return undefined;
    }
    const m = /^\s*(-?\d+(?:\.\d+)?)/.exec(v);
    return m ? Number(m[1]) : undefined;
}

/** Splits "192.168.1.1/24" into address and prefix length. */
export function splitCidr(v: unknown): { address?: string; prefix?: number } {
    if (typeof v !== 'string' || !v.trim()) {
        return {};
    }
    const [address, bits] = v.trim().split('/');
    const prefix = toNumber(bits);
    return {
        address: address || undefined,
        prefix: prefix !== undefined && Number.isInteger(prefix) ? prefix : undefined,
    };
}

/** IPv4 address as an unsigned 32-bit number; anything else gives undefined. */
export function ipv4ToNumber(v: unknown): number | undefined {
    if (typeof v !== 'string' || !/^\d{1,3}(\.\d{1,3}){3}$/.test(v.trim())) {
        return undefined;
    }
    const octets = v.trim().split('.').map(Number);
    return octets.some(o => o > 255) ? undefined : octets.reduce((acc, o) => acc * 256 + o, 0);
}

/** Strict string conversion: only real strings pass, so `null` never becomes "null". */
export function toStr(v: unknown): string | undefined {
    return typeof v === 'string' ? v : undefined;
}

/**
 * Boolean from what OPNsense reports: real booleans, the strings "1"/"0" of its MVC models,
 * and the numbers 1/0 of service lists. Anything else is "not reported".
 */
export function toBool(v: unknown): boolean | undefined {
    if (typeof v === 'boolean') {
        return v;
    }
    if (v === 1 || v === '1') {
        return true;
    }
    if (v === 0 || v === '0') {
        return false;
    }
    return undefined;
}

/**
 * Parses the uptime text of OPNsense's system_time endpoint ("00:12:08" or "3 days, 04:12:05") into
 * seconds. The word "day(s)" is translated for API users with another language, so only its position counts.
 */
export function parseUptime(text: unknown): number | undefined {
    if (typeof text !== 'string') {
        return undefined;
    }
    const m = /^\s*(?:(\d+)\D*,\s*)?(\d+):(\d{2}):(\d{2})\s*$/.exec(text);
    if (!m) {
        return undefined;
    }
    return Number(m[1] ?? 0) * 86_400 + Number(m[2]) * 3600 + Number(m[3]) * 60 + Number(m[4]);
}

/** Load averages from "0.21, 0.34, 0.21". */
export function parseLoadAvg(text: unknown): Array<number | undefined> {
    if (typeof text !== 'string') {
        return [];
    }
    return text.split(',').map(p => toNumber(p.trim()));
}

/** CPU usage in percent (100 − idle) from the "CPU: … 99.8% idle" header line of `top`. */
export function cpuUsageFromTop(headers: unknown): number | undefined {
    if (!Array.isArray(headers)) {
        return undefined;
    }
    for (const line of headers) {
        const m = typeof line === 'string' ? /^CPU:.*?(\d+(?:\.\d+)?)% idle/.exec(line) : null;
        if (m) {
            return Math.round((100 - Number(m[1])) * 10) / 10;
        }
    }
    return undefined;
}

/** Clamps a configured number into [min, max]; non-numbers and NaN fall back to `def`. */
export function clamp(value: unknown, min: number, max: number, def: number): number {
    const n = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : NaN;
    if (!Number.isFinite(n)) {
        return def;
    }
    return Math.min(max, Math.max(min, n));
}

/**
 * Turns successive byte counters into a rate. Keeps the previous sample per key and returns
 * bits per second, or undefined on the first sample, after a counter reset, or when the clock
 * did not advance.
 */
export class RateTracker {
    private readonly last = new Map<string, { bytes: number; at: number }>();

    /** Records a counter sample and returns the rate since the previous one. */
    public bitsPerSecond(key: string, bytes: number | undefined, at: number): number | undefined {
        if (bytes === undefined) {
            return undefined;
        }
        const prev = this.last.get(key);
        this.last.set(key, { bytes, at });
        if (!prev || at <= prev.at || bytes < prev.bytes) {
            return undefined;
        }
        return Math.round(((bytes - prev.bytes) * 8 * 1000) / (at - prev.at));
    }

    /** Drops samples whose key starts with `prefix` (entity removed). */
    public forget(prefix: string): void {
        for (const key of this.last.keys()) {
            if (key.startsWith(prefix)) {
                this.last.delete(key);
            }
        }
    }
}

/** Message of an Error, or the stringified value. */
export function errorMessage(err: unknown): string {
    return err instanceof Error ? err.message : String(err);
}

/**
 * Runs tasks one at a time. Urgent tasks (user commands) go before waiting normal ones (polls), so a command does
 * not sit behind a backlog of status queries.
 */
export class TaskQueue {
    private readonly urgent: Array<() => void> = [];
    private readonly normal: Array<() => void> = [];
    private busy = false;

    /** Queues `fn`; resolves or rejects with its result once it has run. */
    public run<R>(fn: () => Promise<R>, urgent = false): Promise<R> {
        return new Promise<R>((resolve, reject) => {
            (urgent ? this.urgent : this.normal).push(() => {
                Promise.resolve()
                    .then(fn)
                    .then(resolve, reject)
                    .finally(() => {
                        this.busy = false;
                        this.next();
                    });
            });
            this.next();
        });
    }

    private next(): void {
        if (this.busy) {
            return;
        }
        const task = this.urgent.shift() ?? this.normal.shift();
        if (task) {
            this.busy = true;
            task();
        }
    }
}
