/*
 * ioBroker adapter for OPNsense firewalls, using the built-in OPNsense API.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import * as utils from '@iobroker/adapter-core';
import { ApiError, type ClientOptions, fetchFingerprint, OpnSenseClient, type Query } from './lib/client';
import { cleanHost, parseSettings, type Settings } from './lib/config';
import * as F from './lib/features';
import { ObjectWriter } from './lib/objects';
import { PresenceTracker } from './lib/presence';
import type { AliasEntries, FirmwareStatus, PingJob, SearchResult, VipStatus } from './lib/types';
import { errorMessage, normalizeMac, RateTracker, TaskQueue, toNumber } from './lib/util';

/** An endpoint that answered "not available" is retried after this long (a plugin may get installed meanwhile). */
const UNAVAILABLE_RETRY_MS = 30 * 60_000;
/** Ceiling for the poll delay while the firewall is unreachable. */
const MAX_BACKOFF_MS = 5 * 60_000;
/** Consecutive connection-level failures before `info.connection` turns false. */
const FAILURES_BEFORE_OFFLINE = 2;
/** An endpoint that times out repeatedly while the firewall answers other calls is skipped this long. */
const TIMEOUT_RETRY_MS = 10 * 60_000;
/** How often the firewall is asked to look for firmware updates (it contacts its package mirror). */
const UPDATE_CHECK_MS = 24 * 3600_000;
/** How long a presence probe pings before its result is read. */
const PROBE_WAIT_MS = 3000;
/** Wait before restarting after a failed startup. */
const STARTUP_RETRY_MS = 60_000;
/** Commands waiting beyond this are refused, so a runaway script cannot pile up firewall changes. */
const MAX_WAITING_COMMANDS = 20;
/** Description of the adapter's ping jobs, so leftovers from an interrupted run can be found and removed. */
const PROBE_TAG = 'ioBroker presence probe';
/** Answers meaning "this endpoint is not usable here", not "the firewall is down". */
const ENDPOINT_KINDS = new Set(['forbidden', 'notFound']);

type TierName = 'fast' | 'status' | 'network' | 'config';

interface Tier {
    name: TierName;
    jobs: Array<(ctx: F.FeatureContext) => Promise<void>>;
    timer?: ioBroker.Timeout;
    running: boolean;
    /** Set when a run was requested while one was in progress. */
    again: boolean;
}

class Opnsense extends utils.Adapter {
    private settings?: Settings;
    private client?: OpnSenseClient;
    private writer!: ObjectWriter;
    private readonly rates = new RateTracker();
    private presence = new PresenceTracker(0);
    private readonly tiers = new Map<TierName, Tier>();
    private unloaded = false;

    /** Serialises all API calls, so a small firewall is never flooded. */
    private readonly queue = new TaskQueue();
    /** Commands run one at a time, so multi-step ones (read then toggle, change then apply) cannot interleave. */
    private commands: Promise<unknown> = Promise.resolve();
    private waitingCommands = 0;
    /** Set while a command runs: its API calls go before queued polls. */
    private readonly inCommand = new AsyncLocalStorage<boolean>();

    private isConnected = false;
    private failures = 0;
    private lastErrorText = '';
    private readonly unavailable = new Map<string, number>();
    /** Paths whose last answer was "not found" or "forbidden": not in use on this firewall, rather than failed. */
    private readonly notOffered = new Set<string>();
    /** Consecutive timeouts per path, and paths skipped because of them (cleared on reconnect). */
    private readonly timeouts = new Map<string, number>();
    private readonly skippedForTimeouts = new Set<string>();
    /** When the firewall last answered anything, and when any call last timed out. */
    private lastAnswerAt = 0;
    private lastTimeoutAt = 0;
    /**
     * Failures of the liveness probe while the firewall still answers (missing privilege, server error).
     * Counted separately: only a probe success resets them, so other endpoints answering cannot hide a broken probe.
     */
    private probeFailures = 0;
    private lastProbeErrorText = '';
    private readonly reported = new Set<string>();
    private lastUpdateCheck = 0;
    private probeJobsCleaned = false;

    private services: F.ServiceIndex = new Map();
    private rules = new Map<string, string>();
    private wake: F.WakeIndex = new Map();
    /** Interface description/device name → id, for Wake-on-LAN requests that name the interface loosely. */
    private ifaceIds = new Map<string, string>();
    private hosts: unknown[] = [];

    public constructor(options: Partial<utils.AdapterOptions> = {}) {
        super({ ...options, name: 'opnsense' });
        this.on('ready', this.onReady.bind(this));
        this.on('stateChange', this.onStateChange.bind(this));
        this.on('message', this.onMessage.bind(this));
        this.on('unload', this.onUnload.bind(this));
    }

    // ---- lifecycle --------------------------------------------------------------------------

    private async onReady(): Promise<void> {
        try {
            await this.start();
        } catch (err) {
            // e.g. the objects database not answering: try again later instead of half-running or crashing
            this.log.error(`Startup failed: ${errorMessage(err)}. Restarting in 1 minute.`);
            this.setTimeout(() => this.restart(), STARTUP_RETRY_MS);
        }
    }

    private async start(): Promise<void> {
        this.writer = new ObjectWriter(this, () => this.unloaded);
        await this.setState('info.connection', false, true);

        const { settings, errors } = parseSettings(this.config);
        if (!settings) {
            for (const e of errors) {
                this.log.error(`Configuration: ${e}`);
            }
            this.log.error('Polling not started. Fix the instance settings and save them.');
            return;
        }
        this.settings = settings;
        if (settings.client.protocol === 'https' && settings.client.tlsMode === 'insecure') {
            this.log.warn(
                'Certificate verification is turned off. Anyone on the network path could read the API credentials; prefer certificate pinning.',
            );
        }
        if (settings.client.protocol === 'http') {
            this.log.warn('Using plain HTTP: API credentials are sent unencrypted.');
        }
        this.presence = new PresenceTracker(settings.presenceGraceMs);

        await this.writer.load();
        if (this.unloaded) {
            return;
        }
        await this.cleanUpDisabledParts(settings);
        if (this.unloaded) {
            return;
        }
        await this.restorePresence();
        if (this.unloaded) {
            return;
        }
        if (settings.powerControl) {
            await this.writer.channel('control', 'Control');
            await this.writer.defineState('control.reboot', F.button('Reboot the firewall'));
            await this.writer.defineState('control.halt', F.button('Shut down the firewall'));
        }

        this.subscribeStates('services.*.start');
        this.subscribeStates('services.*.stop');
        this.subscribeStates('services.*.restart');
        this.subscribeStates('firewall.rules.*.enabled');
        this.subscribeStates('carp.enabled');
        this.subscribeStates('carp.maintenanceMode');
        this.subscribeStates('control.*');
        this.subscribeStates('devices.*.wake');

        if (this.unloaded) {
            return;
        }
        this.client = new OpnSenseClient(settings.client);
        this.log.info(
            `Connecting to OPNsense at ${settings.client.protocol}://${settings.client.host}:${settings.client.port}`,
        );
        this.buildTiers(settings);
        // config first (version info, rule list), then the rest; the queue keeps them from overlapping
        let delay = 0;
        for (const name of ['config', 'status', 'fast', 'network'] as TierName[]) {
            const tier = this.tiers.get(name);
            if (tier) {
                tier.timer = this.setTimeout(
                    () => this.runTier(tier).catch(e => this.log.error(`Poll ${tier.name} failed: ${errorMessage(e)}`)),
                    delay,
                );
                delay += 500;
            }
        }
    }

    private onUnload(callback: () => void): void {
        this.unloaded = true;
        try {
            for (const tier of this.tiers.values()) {
                if (tier.timer) {
                    this.clearTimeout(tier.timer);
                }
            }
            this.client?.close();
            this.setState('info.connection', false, true).catch(() => {
                // the states database may already be closed
            });
        } catch {
            // nothing left to clean up
        }
        callback();
    }

    /**
     * Removes the objects of features the user switched off: their values would freeze, and switches in them would
     * still act on the firewall. Subtrees with history or other custom settings stay (see ObjectWriter.remove).
     */
    private async cleanUpDisabledParts(s: Settings): Promise<void> {
        const w = this.writer;
        const off: [boolean, string][] = [
            [s.powerControl, 'control'],
            [s.interfaces, 'interfaces'],
            [s.gateways, 'gateways'],
            [s.services, 'services'],
            [s.vpn, 'vpn'],
            [s.carp, 'carp'],
            [s.network, 'network'],
            // devices come from the network poll only
            [s.network, 'devices'],
            [s.firewallRules, 'firewall.rules'],
            [s.aliases, 'firewall.aliases'],
            [s.firewallRules || s.aliases, 'firewall'],
        ];
        for (const [enabled, id] of off) {
            if (!enabled && w.has(id)) {
                await w.remove(id);
            }
        }
        if (s.services && !s.serviceControl) {
            for (const key of w.childKeys('services')) {
                for (const action of ['start', 'stop', 'restart']) {
                    if (w.has(`services.${key}.${action}`)) {
                        await w.remove(`services.${key}.${action}`);
                    }
                }
            }
        }
        // Devices removed from the presence list. Disabled rows keep their objects (history, aliases).
        if (s.network && !s.trackAllHosts) {
            const configured = F.configuredMacs(s.watched);
            for (const key of w.childKeys('devices')) {
                const obj = await this.getObjectAsync(`devices.${key}`);
                const mac = normalizeMac(obj?.native?.mac);
                if (obj?.type === 'device' && mac && !configured.has(mac)) {
                    await w.remove(`devices.${key}`);
                    if (!w.has(`devices.${key}`)) {
                        this.log.info(`Removed device ${mac}: no longer in the presence list`);
                    }
                }
            }
        }
    }

    /** Seeds the presence debounce from the last run so a restart does not report everyone as gone. */
    private async restorePresence(): Promise<void> {
        for (const key of this.writer.childKeys('devices')) {
            const st = await this.getStateAsync(`devices.${key}.lastSeen`);
            const ip = await this.getStateAsync(`devices.${key}.ip`);
            const obj = await this.getObjectAsync(`devices.${key}`);
            const mac = normalizeMac(obj?.native?.mac);
            if (mac && typeof st?.val === 'number') {
                this.presence.seed(mac, st.val, typeof ip?.val === 'string' ? ip.val : undefined);
            }
        }
    }

    // ---- polling ----------------------------------------------------------------------------

    private buildTiers(s: Settings): void {
        const add = (name: TierName, jobs: Tier['jobs']): void => {
            if (jobs.length) {
                this.tiers.set(name, { name, jobs, running: false, again: false });
            }
        };
        const fast: Tier['jobs'] = [];
        if (s.interfaces) {
            fast.push(F.pollInterfaces);
        }
        if (s.gateways) {
            fast.push(F.pollGateways);
        }
        // System status doubles as the liveness probe, so it always runs.
        const status: Tier['jobs'] = [F.pollSystemStatus];
        if (s.services) {
            status.push(async ctx => {
                const idx = await F.pollServices(ctx, s.serviceControl);
                if (idx) {
                    this.services = idx;
                }
            });
        }
        if (s.vpn) {
            status.push(F.pollVpn);
        }
        if (s.carp) {
            status.push(F.pollCarp);
        }
        const network: Tier['jobs'] = [];
        if (s.network) {
            network.push(async ctx => {
                const r = await F.pollNetwork(ctx, {
                    watched: s.watched,
                    trackAll: s.trackAllHosts,
                    tracker: this.presence,
                    probe: s.presenceProbe ? ip => this.probeHost(ip) : undefined,
                });
                if (r) {
                    // a failed query leaves its part unknown: getHosts and Wake-on-LAN keep what the last poll knew
                    this.wake = r.hostsKnown && r.ifacesKnown ? r.wake : new Map([...this.wake, ...r.wake]);
                    if (r.ifacesKnown) {
                        this.ifaceIds = r.ifaceIds;
                    }
                    if (r.hostsKnown) {
                        this.hosts = r.sightings;
                    }
                }
            });
        }
        const config: Tier['jobs'] = [];
        if (s.checkUpdates) {
            config.push(() => this.requestUpdateCheck());
        }
        config.push(F.pollSystemInfo);
        if (s.firewallRules) {
            config.push(async ctx => {
                const idx = await F.pollFirewallRules(ctx, s.ruleFilter, s.ruleSwitching);
                if (idx) {
                    this.rules = idx;
                }
            });
        }
        if (s.aliases) {
            config.push(F.pollFirewallAliases);
        }
        add('fast', fast);
        add('status', status);
        add('network', network);
        add('config', config);
    }

    private async runTier(tier: Tier): Promise<void> {
        tier.timer = undefined;
        if (this.unloaded) {
            return;
        }
        tier.running = true;
        const ctx: F.FeatureContext = {
            w: this.writer,
            rates: this.rates,
            now: Date.now(),
            fetch: async <R>(path: string, query?: Query): Promise<R | undefined> => {
                const data = await this.fetch<R>(path, query);
                // time of the answer, not of the tier start: calls may wait in the queue (rates depend on it)
                ctx.now = Date.now();
                return data;
            },
            notOffered: path => this.notOffered.has(path),
        };
        for (const job of tier.jobs) {
            if (this.unloaded) {
                break;
            }
            try {
                await job(ctx);
            } catch (err) {
                if (err instanceof ApiError && err.isConnectionLevel) {
                    break; // already counted and logged in fetch(); the rest of this tier would fail the same way
                }
                this.logOnce(
                    `job:${tier.name}:${errorMessage(err)}`,
                    'warn',
                    `Updating ${tier.name} data failed: ${errorMessage(err)}`,
                );
            }
        }
        tier.running = false;
        if (this.unloaded) {
            return;
        }
        // Re-arm at the end, so a slow firewall can never cause overlapping runs.
        const delay = tier.again ? 0 : this.nextDelay(tier.name);
        tier.again = false;
        // outside any command context, so a poll a command triggered does not inherit its urgent lane
        tier.timer = this.inCommand.exit(() =>
            this.setTimeout(
                () => this.runTier(tier).catch(e => this.log.error(`Poll ${tier.name} failed: ${errorMessage(e)}`)),
                delay,
            ),
        );
    }

    /** Runs a tier soon (after a command), without waiting for its regular period. */
    private refresh(name: TierName): void {
        const tier = this.tiers.get(name);
        if (!tier || this.unloaded) {
            return;
        }
        if (tier.running) {
            tier.again = true;
            return;
        }
        if (tier.timer) {
            this.clearTimeout(tier.timer);
        }
        tier.timer = this.inCommand.exit(() =>
            this.setTimeout(
                () => this.runTier(tier).catch(e => this.log.error(`Poll ${tier.name} failed: ${errorMessage(e)}`)),
                1000,
            ),
        );
    }

    private nextDelay(name: TierName): number {
        const base = this.settings!.intervals[name];
        if (this.failures < FAILURES_BEFORE_OFFLINE) {
            return base;
        }
        // Back off while the firewall is unreachable: 2×, 4×, … the period, capped.
        const factor = 2 ** Math.min(6, this.failures - FAILURES_BEFORE_OFFLINE + 1);
        return Math.max(base, Math.min(MAX_BACKOFF_MS, this.settings!.intervals.fast * factor));
    }

    /** Puts an API call into the queue. */
    private call<R>(fn: (c: OpnSenseClient) => Promise<R>): Promise<R> {
        const run = (): Promise<R> => {
            if (this.unloaded || !this.client) {
                return Promise.reject(new ApiError('network', 'Adapter is stopping'));
            }
            return fn(this.client);
        };
        return this.queue.run(run, this.inCommand.getStore() === true);
    }

    /**
     * GET for pollers. Resolves undefined when the endpoint gave no usable data:
     * - not offered / not permitted / plugin missing: skipped for a while, logged once;
     * - transient server or validation error: retried on the next poll;
     * - repeated timeouts on one endpoint while the firewall answers others: skipped for a while.
     * Failures that mean the firewall is unreachable are counted against the connection and rethrown.
     */
    private async fetch<R>(path: string, query?: Query): Promise<R | undefined> {
        const until = this.unavailable.get(path);
        if (until !== undefined && Date.now() < until) {
            return undefined;
        }
        try {
            const data = await this.call(c => c.get<R>(path, query));
            this.unavailable.delete(path);
            this.notOffered.delete(path);
            this.timeouts.delete(path);
            // this endpoint recovered: a later failure episode should warn again
            for (const key of [...this.reported]) {
                if (key.endsWith(`:${path}`) || key.startsWith(`unavailable:${path}:`)) {
                    this.reported.delete(key);
                }
            }
            this.onSuccess(path === F.PROBE_PATH);
            return data;
        } catch (err) {
            if (!(err instanceof ApiError) || this.unloaded) {
                // a request cut off by stopping the instance says nothing about the firewall
                throw err;
            }
            this.notOffered.delete(path);
            const probe = path === F.PROBE_PATH;
            if (probe && (ENDPOINT_KINDS.has(err.kind) || err.kind === 'server' || err.kind === 'validation')) {
                // The firewall answered, but the probe is unusable. It is required, so this takes the connection
                // down after repeated failures; the other jobs of the tier keep running.
                this.onProbeFailure(
                    err.kind === 'forbidden'
                        ? 'The API user lacks the privilege "Lobby: Dashboard", which the adapter needs to check the connection. Grant it on the firewall.'
                        : `${F.PROBE_PATH} failed: ${err.message}`,
                );
                return undefined;
            }
            if (ENDPOINT_KINDS.has(err.kind)) {
                this.notOffered.add(path);
                this.onSuccess(); // the firewall answered, so the connection itself is fine
                this.unavailable.set(path, Date.now() + UNAVAILABLE_RETRY_MS);
                this.reportUnavailable(path, err);
                return undefined;
            }
            if (err.kind === 'server' || err.kind === 'validation') {
                this.logOnce(`transient:${path}`, 'warn', `${path} failed: ${err.message}. Retrying on the next poll.`);
                return undefined;
            }
            // A timeout is blamed on the endpoint only if the firewall answered something since the previous
            // timeout; otherwise the firewall itself is stalled and it counts against the connection.
            const firewallAnswering = this.lastAnswerAt > this.lastTimeoutAt;
            if (err.kind === 'timeout') {
                this.lastTimeoutAt = Date.now();
            }
            if (err.kind === 'timeout' && !probe && this.isConnected && firewallAnswering) {
                const n = (this.timeouts.get(path) ?? 0) + 1;
                this.timeouts.set(path, n);
                if (n >= 2) {
                    this.timeouts.delete(path);
                    this.unavailable.set(path, Date.now() + TIMEOUT_RETRY_MS);
                    this.skippedForTimeouts.add(path);
                    this.logOnce(
                        `timeout:${path}`,
                        'warn',
                        `${path} keeps timing out while the firewall answers other requests; skipping it for ${TIMEOUT_RETRY_MS / 60_000} minutes. Raise the request timeout if this repeats.`,
                    );
                } else {
                    this.log.debug(`${path} timed out`);
                }
                return undefined;
            }
            this.log.debug(`${path}: ${err.message}`);
            this.onFailure(err);
            throw err;
        }
    }

    private reportUnavailable(path: string, err: ApiError): void {
        const key = `unavailable:${path}:${err.kind}`;
        if (err.kind === 'forbidden') {
            this.logOnce(
                key,
                'warn',
                `The API user may not read ${path}. Grant the matching privilege on the firewall or disable the feature.`,
            );
        } else {
            this.logOnce(
                key,
                'info',
                `${path} is not available on this firewall (older OPNsense version or plugin not installed); skipping it.`,
            );
        }
    }

    private onSuccess(probe = false): void {
        this.lastAnswerAt = Date.now();
        this.failures = 0;
        this.lastErrorText = '';
        if (probe) {
            if (this.probeFailures) {
                this.log.info(`${F.PROBE_PATH} answers again`);
            }
            this.probeFailures = 0;
            this.lastProbeErrorText = '';
        }
        this.updateConnection(true);
    }

    /** A failure that means the firewall is unreachable or rejects us: counted, logged once per distinct message. */
    private onFailure(err: ApiError): void {
        this.failures++;
        const text = describe(err);
        if (text !== this.lastErrorText) {
            this.lastErrorText = text;
            if (err.kind === 'auth') {
                this.log.error(text);
            } else {
                this.log.warn(text);
            }
        } else {
            this.log.debug(text);
        }
        this.updateConnection();
    }

    private onProbeFailure(text: string): void {
        this.probeFailures++;
        if (text !== this.lastProbeErrorText) {
            this.lastProbeErrorText = text;
            this.log.error(text);
        } else {
            this.log.debug(text);
        }
        this.updateConnection();
    }

    /**
     * Derives info.connection from both failure counters and logs the transitions once. Only an answer from the
     * firewall (`answered`) can bring the connection up; a failure can only take it down.
     */
    private updateConnection(answered = false): void {
        if (this.unloaded) {
            return;
        }
        const ok = this.failures < FAILURES_BEFORE_OFFLINE && this.probeFailures < FAILURES_BEFORE_OFFLINE;
        if (ok && answered && !this.isConnected) {
            this.isConnected = true;
            // endpoints skipped for timing out were probably victims of the outage: try them again
            for (const p of this.skippedForTimeouts) {
                this.unavailable.delete(p);
            }
            this.skippedForTimeouts.clear();
            this.setState('info.connection', true, true).catch(e =>
                this.log.debug(`Cannot set info.connection: ${errorMessage(e)}`),
            );
            this.log.info(
                this.reported.has('connection-lost') ? 'Connection to OPNsense restored' : 'Connected to OPNsense',
            );
            this.reported.delete('connection-lost');
        } else if (!ok && this.isConnected) {
            this.isConnected = false;
            this.setState('info.connection', false, true).catch(e =>
                this.log.debug(`Cannot set info.connection: ${errorMessage(e)}`),
            );
            this.reported.add('connection-lost');
            this.log.warn(
                this.failures >= FAILURES_BEFORE_OFFLINE
                    ? 'Connection to OPNsense lost; retrying with back-off'
                    : 'OPNsense answers, but its status endpoint does not; reporting the connection as down',
            );
        }
    }

    private logOnce(key: string, level: 'info' | 'warn', text: string): void {
        if (this.reported.has(key)) {
            this.log.debug(text);
            return;
        }
        this.reported.add(key);
        this.log[level](text);
    }

    /**
     * Asks the firewall to look for firmware updates, at most once a day. The check runs in the background on
     * the firewall; its result shows up in the firmware status a little later.
     */
    private async requestUpdateCheck(): Promise<void> {
        if (Date.now() - this.lastUpdateCheck < UPDATE_CHECK_MS) {
            return;
        }
        const st = await this.fetch<FirmwareStatus>('/api/core/firmware/status');
        if (!st) {
            return;
        }
        this.lastUpdateCheck = Date.now();
        // the firewall's own (or another tool's) check from the last day is good enough
        const last = Date.parse((st.last_check ?? '').replace(/\s+/g, ' '));
        if (Number.isFinite(last) && Date.now() - last < UPDATE_CHECK_MS) {
            return;
        }
        try {
            await this.call(c => c.post('/api/core/firmware/check'));
            this.log.debug('Requested a firmware update check');
            this.setTimeout(() => this.refresh('config'), 60_000);
        } catch (err) {
            if (err instanceof ApiError && err.kind === 'forbidden') {
                this.logOnce(
                    'updatecheck:forbidden',
                    'info',
                    'The API user may not start a firmware update check (privilege "System: Firmware"); update information is shown only after a check on the firewall.',
                );
            } else {
                this.log.debug(`Firmware update check failed: ${errorMessage(err)}`);
            }
        }
    }

    // ---- commands ---------------------------------------------------------------------------

    private async onStateChange(id: string, state: ioBroker.State | null | undefined): Promise<void> {
        if (!state || state.ack || this.unloaded || !this.client) {
            return;
        }
        const rel = id.slice(this.namespace.length + 1);
        try {
            const handled = await this.exclusive(() => this.command(rel, state.val));
            if (!handled) {
                this.log.debug(`No handler for ${rel}`);
            }
        } catch (err) {
            this.log.warn(`Command ${rel} failed: ${errorMessage(err)}`);
            // put switches back to the firewall's real value
            if (rel.startsWith('firewall.')) {
                this.refresh('config');
            }
            this.refresh('status');
        }
    }

    /** Runs a command after any command still running has finished. */
    private exclusive<R>(fn: () => Promise<R>): Promise<R> {
        if (this.waitingCommands >= MAX_WAITING_COMMANDS) {
            return Promise.reject(new Error(`too many commands waiting (${MAX_WAITING_COMMANDS}); try again later`));
        }
        this.waitingCommands++;
        const run = (): Promise<R> => {
            this.waitingCommands--;
            return this.inCommand.run(true, fn);
        };
        const p = this.commands.then(run, run);
        this.commands = p.catch(() => undefined);
        return p;
    }

    /** Executes a command written to a state. Returns false when the id is not a command. */
    private async command(rel: string, val: ioBroker.StateValue): Promise<boolean> {
        // buttons act on a press (true) only: a script resetting one to false must not halt the firewall
        if (
            val !== true &&
            /^(services\.[^.]+\.(start|stop|restart)|control\.(reboot|halt)|devices\.[^.]+\.wake)$/.test(rel)
        ) {
            this.log.debug(`Ignoring ${rel} = ${String(val)}: buttons act on true only`);
            return true;
        }
        let m: RegExpExecArray | null;
        if ((m = /^services\.([^.]+)\.(start|stop|restart)$/.exec(rel))) {
            if (!this.settings?.serviceControl) {
                return false;
            }
            await this.serviceAction(m[1], m[2] as 'start' | 'stop' | 'restart');
            await this.setState(rel, { val, ack: true });
            this.refresh('status');
            return true;
        }
        // switched-off features: objects kept for their history settings must not act on the firewall
        if (
            (rel.startsWith('firewall.rules.') && !this.settings?.firewallRules) ||
            (rel.startsWith('carp.') && !this.settings?.carp)
        ) {
            return false;
        }
        // switches act on true/false only: !!"false" would do the opposite of what a script meant
        if (
            /^(firewall\.rules\.[^.]+\.enabled|carp\.enabled|carp\.maintenanceMode)$/.test(rel) &&
            typeof val !== 'boolean'
        ) {
            throw new Error(`${rel} needs true or false, not ${JSON.stringify(val)}`);
        }
        if ((m = /^firewall\.rules\.([^.]+)\.enabled$/.exec(rel))) {
            if (!this.settings?.ruleSwitching) {
                throw new Error('switching firewall rules is not allowed in the instance settings');
            }
            // only rules the last poll found: a rule object kept for its history settings no longer acts
            const uuid = this.rules.get(m[1]);
            if (!uuid) {
                throw new Error('rule not known (yet), or no longer matching the rule filter; wait for the next poll');
            }
            await this.setRuleEnabled(uuid, val as boolean);
            await this.setState(rel, { val, ack: true });
            return true;
        }
        if (rel === 'carp.enabled') {
            await this.call(c => c.post(`/api/diagnostics/interface/carp_status/${val ? 'enable' : 'disable'}`));
            await this.setState(rel, { val, ack: true });
            this.refresh('status');
            return true;
        }
        if (rel === 'carp.maintenanceMode') {
            // the API only toggles maintenance mode, so act only when the firewall is not already there
            const st = await this.call(c => c.get<VipStatus>('/api/diagnostics/interface/get_vip_status'));
            if (!!st?.carp?.maintenancemode !== val) {
                await this.call(c => c.post('/api/diagnostics/interface/carp_status/maintenance'));
            }
            await this.setState(rel, { val, ack: true });
            this.refresh('status');
            return true;
        }
        if (rel === 'control.reboot' || rel === 'control.halt') {
            if (!this.settings?.powerControl) {
                return false;
            }
            this.log.warn(`${rel === 'control.reboot' ? 'Rebooting' : 'Shutting down'} the firewall on request`);
            await this.call(c =>
                c.post(rel === 'control.reboot' ? '/api/core/system/reboot' : '/api/core/system/halt'),
            );
            await this.setState(rel, { val, ack: true });
            return true;
        }
        if ((m = /^devices\.([^.]+)\.wake$/.exec(rel))) {
            const obj = await this.getObjectAsync(`devices.${m[1]}`);
            const mac = normalizeMac(obj?.native?.mac);
            if (!mac) {
                throw new Error('device has no MAC address');
            }
            await this.wakeOnLan(mac);
            await this.setState(rel, { val, ack: true });
            return true;
        }
        return false;
    }

    /** Starts, stops or restarts a service by its object key or its OPNsense id ("name" or "name/instance"). */
    private async serviceAction(keyOrId: string, action: 'start' | 'stop' | 'restart'): Promise<void> {
        const svc = this.services.get(keyOrId) ?? [...this.services.values()].find(s => s.id === keyOrId);
        if (!svc) {
            throw new Error(`unknown service ${keyOrId}`);
        }
        if (svc.locked && action !== 'restart') {
            throw new Error(`${svc.description ?? svc.id} is an essential service; OPNsense only allows restarting it`);
        }
        this.log.info(`Service ${svc.description ?? svc.id}: ${action}`);
        const path = svc.id
            .split('/')
            .map(p => encodeURIComponent(p))
            .join('/');
        await this.call(c => c.post(`/api/core/service/${action}/${path}`));
    }

    /** Switches a rule by its UUID and applies the rule set. */
    private async setRuleEnabled(uuid: string, enabled: boolean): Promise<void> {
        if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(uuid)) {
            throw new Error(`invalid rule UUID ${uuid}`);
        }
        this.log.info(`Firewall rule ${uuid}: ${enabled ? 'enable' : 'disable'}`);
        // an unknown UUID is refused with {"result": "failed"}, which the client turns into an error
        await this.call(c => c.post(`/api/firewall/filter/toggle_rule/${uuid}/${enabled ? 1 : 0}`));
        const applied = await this.call(c => c.post<{ status?: string }>('/api/firewall/filter/apply'));
        this.refresh('config');
        const status = typeof applied?.status === 'string' ? applied.status.trim() : 'OK';
        if (!status.toUpperCase().startsWith('OK')) {
            throw new Error(`applying the firewall rules failed: ${status}`);
        }
        // a 200 answer is not proof: read the rule back (an unknown UUID gives an empty array)
        const now = await this.call(c =>
            c.get<{ rule?: { enabled?: string } } | unknown[]>(`/api/firewall/filter/get_rule/${uuid}`),
        );
        const state = Array.isArray(now) ? undefined : now?.rule?.enabled;
        if (state === undefined) {
            throw new Error(`firewall rule ${uuid} not found after the change`);
        }
        if (state !== (enabled ? '1' : '0')) {
            throw new Error(
                `firewall rule ${uuid} is still ${state === '1' ? 'enabled' : 'disabled'} after the change`,
            );
        }
    }

    /** Marks this instance's ping jobs, so instances sharing a firewall leave each other's jobs alone. */
    private get probeTag(): string {
        return `${PROBE_TAG} (${this.namespace})`;
    }

    /** Removes ping jobs an interrupted earlier run left running on the firewall. */
    private async cleanProbeJobs(): Promise<void> {
        const jobs = await this.call(c => c.get<SearchResult<PingJob>>('/api/diagnostics/ping/search_jobs'));
        for (const j of jobs?.rows ?? []) {
            // PROBE_TAG alone: a job 0.1.0 left behind, before jobs carried the instance
            if ((j.description === this.probeTag || j.description === PROBE_TAG) && j.id) {
                await this.call(c => c.post(`/api/diagnostics/ping/remove/${encodeURIComponent(j.id!)}`));
            }
        }
    }

    /** Has the firewall ping a host for a few seconds; a reply, or just the ARP exchange it causes, reveals a quiet device. */
    private async probeHost(ip: string): Promise<boolean> {
        let id: string | undefined;
        try {
            if (!this.probeJobsCleaned) {
                await this.cleanProbeJobs();
                this.probeJobsCleaned = true;
            }
            const job = await this.call(c =>
                c.post<{ uuid?: string }>('/api/diagnostics/ping/set', {
                    ping: { settings: { hostname: ip, fam: 'ip', description: this.probeTag } },
                }),
            );
            id = job?.uuid;
            if (!id) {
                return false;
            }
            const jobId = id;
            await this.call(c => c.post(`/api/diagnostics/ping/start/${jobId}`));
            await this.delay(PROBE_WAIT_MS);
            const jobs = await this.call(c => c.get<SearchResult<PingJob>>('/api/diagnostics/ping/search_jobs'));
            const mine = jobs?.rows?.find(j => j.id === jobId);
            return (toNumber(mine?.received) ?? 0) > 0;
        } catch (err) {
            if (err instanceof ApiError && err.kind === 'forbidden') {
                this.logOnce(
                    'probe:forbidden',
                    'warn',
                    'Presence probing needs the privilege "Diagnostics: Ping"; without it quiet devices may be reported away.',
                );
            } else {
                this.log.debug(`Probing ${ip} failed: ${errorMessage(err)}`);
            }
            return false;
        } finally {
            if (id && !this.unloaded) {
                const jobId = id;
                await this.call(c => c.post(`/api/diagnostics/ping/remove/${jobId}`)).catch(e =>
                    this.log.debug(`Removing ping job failed: ${errorMessage(e)}`),
                );
            }
        }
    }

    private async wakeOnLan(mac: string, iface?: string): Promise<void> {
        const target = (iface && (this.ifaceIds.get(iface.toLowerCase()) ?? iface)) || this.wake.get(mac);
        if (!target) {
            throw new Error(`no interface known for ${mac}; set it in the presence list or pass it to the command`);
        }
        this.log.info(`Wake-on-LAN for ${mac} on ${target}`);
        let r: { status?: string; error_msg?: string } | unknown[];
        try {
            r = await this.call(c =>
                c.post<{ status?: string; error_msg?: string } | unknown[]>('/api/wol/wol/set', {
                    wake: { interface: target, mac },
                }),
            );
        } catch (err) {
            if (err instanceof ApiError && err.kind === 'notFound') {
                throw new Error('Wake-on-LAN needs the os-wol plugin on the firewall (System > Firmware > Plugins)');
            }
            throw err;
        }
        // OK on success; an empty array when validation failed; status "error" when the interface has no static IPv4
        const status = Array.isArray(r) ? undefined : r?.status;
        if (status?.toUpperCase() !== 'OK') {
            const why = Array.isArray(r) ? undefined : r?.error_msg;
            throw new Error(
                `Wake-on-LAN rejected for ${mac} on ${target}${why ? `: ${why}` : ' (invalid MAC or interface)'}`,
            );
        }
    }

    /**
     * Every entry of an alias table. A plain GET stops at 9999 rows (OPNsense's recordset default), which would hide
     * an entry to remove from a large table; a POST may ask for all rows.
     */
    private listAlias(c: OpnSenseClient, name: string): Promise<AliasEntries> {
        return c.post<AliasEntries>(`/api/firewall/alias_util/list/${name}`, { rowCount: -1 });
    }

    /** Adds an address to, or removes it from, a host or network alias. The firewall table is updated at once. */
    private async changeAlias(name: string, entry: string, add: boolean): Promise<string[]> {
        if (!/^[A-Za-z0-9_]+$/.test(name)) {
            throw new Error(`invalid alias name ${name}`);
        }
        const before = await this.call(c => this.listAlias(c, name));
        const present = (before?.rows ?? []).some(r => r.ip === entry);
        // OPNsense does not deduplicate reliably, so the adapter only adds what is missing
        if (add !== present) {
            await this.call(c =>
                c.post(`/api/firewall/alias_util/${add ? 'add' : 'delete'}/${name}`, { address: entry }),
            );
        }
        const after = await this.call(c => this.listAlias(c, name));
        this.refresh('config');
        return (after?.rows ?? []).map(r => r.ip ?? '').filter(Boolean);
    }

    // ---- messages ---------------------------------------------------------------------------

    private async onMessage(obj: ioBroker.Message): Promise<void> {
        if (!obj || typeof obj !== 'object') {
            return;
        }
        const reply = (res: unknown): void => {
            if (obj.callback) {
                this.sendTo(obj.from, obj.command, res as ioBroker.MessagePayload, obj.callback);
            }
        };
        const msg = (obj.message && typeof obj.message === 'object' ? obj.message : {}) as Record<string, unknown>;
        try {
            // the settings-page buttons: only the admin may test a target with the saved credentials or probe a host
            if (
                (obj.command === 'testConnection' || obj.command === 'readFingerprint') &&
                !String(obj.from).startsWith('system.adapter.admin.')
            ) {
                return reply({ error: `${obj.command} is only available from the instance settings` });
            }
            switch (obj.command) {
                case 'testConnection':
                    return reply({ result: await this.testConnection(msg) });
                case 'readFingerprint': {
                    const host = cleanHost(msg.host);
                    if (!host) {
                        return reply({ error: 'Enter the firewall address first' });
                    }
                    const fp = await fetchFingerprint(host, toNumber(msg.port) ?? 443, 10_000);
                    // `native` makes the admin put the value into the form field
                    return reply({ native: { certFingerprint: fp }, result: fp });
                }
            }
            if (!this.client) {
                return reply({ error: 'Not connected: the adapter is not configured or still starting' });
            }
            switch (obj.command) {
                case 'wakeOnLan': {
                    const mac = normalizeMac(msg.mac);
                    if (!mac) {
                        return reply({ error: 'mac is missing or invalid' });
                    }
                    const iface = typeof msg.interface === 'string' ? msg.interface : undefined;
                    await this.exclusive(() => this.wakeOnLan(mac, iface));
                    return reply({ result: 'ok' });
                }
                case 'serviceAction': {
                    const action = msg.action;
                    if (action !== 'start' && action !== 'stop' && action !== 'restart') {
                        return reply({ error: 'action must be start, stop or restart' });
                    }
                    if (!this.settings?.serviceControl) {
                        return reply({ error: 'Service control is disabled in the instance settings' });
                    }
                    await this.exclusive(() =>
                        this.serviceAction(typeof msg.service === 'string' ? msg.service : '', action),
                    );
                    this.refresh('status');
                    return reply({ result: 'ok' });
                }
                case 'setRuleEnabled': {
                    if (typeof msg.uuid !== 'string' || typeof msg.enabled !== 'boolean') {
                        return reply({ error: 'uuid (string) and enabled (boolean) are required' });
                    }
                    if (!this.settings?.firewallRules) {
                        return reply({ error: 'Firewall rules are disabled in the instance settings' });
                    }
                    if (!this.settings?.ruleSwitching) {
                        return reply({ error: 'Switching firewall rules is not allowed in the instance settings' });
                    }
                    const { uuid, enabled } = msg;
                    if (![...this.rules.values()].includes(uuid)) {
                        return reply({
                            error: 'Rule not known (yet), or not matching "Only rules whose description contains"; wait for the next poll',
                        });
                    }
                    await this.exclusive(() => this.setRuleEnabled(uuid, enabled));
                    return reply({ result: 'ok' });
                }
                case 'aliasAddEntry':
                case 'aliasRemoveEntry': {
                    if (typeof msg.alias !== 'string' || typeof msg.entry !== 'string' || !msg.entry.trim()) {
                        return reply({ error: 'alias and entry are required' });
                    }
                    if (!this.settings?.aliases) {
                        return reply({ error: 'Firewall aliases are disabled in the instance settings' });
                    }
                    if (!this.settings?.aliasChanges) {
                        return reply({ error: 'Changing alias entries is not allowed in the instance settings' });
                    }
                    const { alias, entry } = msg;
                    const entries = await this.exclusive(() =>
                        this.changeAlias(alias, entry.trim(), obj.command === 'aliasAddEntry'),
                    );
                    return reply({ result: { name: msg.alias, entries } });
                }
                case 'getHosts':
                    return reply({ result: this.hosts });
                default:
                    return reply({ error: `Unknown command ${obj.command}` });
            }
        } catch (err) {
            reply({ error: errorMessage(err) });
        }
    }

    /**
     * "Test connection" in the instance settings: uses the values in the form, not the saved ones.
     * The saved key and secret are never filled in, so they cannot be sent to a host given in the message.
     */
    private async testConnection(form: Record<string, unknown>): Promise<string> {
        const merged = { ...this.config, apiKey: '', apiSecret: '', ...form } as Record<string, unknown>;
        const { settings, errors } = parseSettings(merged);
        if (!settings) {
            throw new Error(errors.join(' '));
        }
        const opts: ClientOptions = { ...settings.client };
        const client = new OpnSenseClient(opts);
        try {
            await client.get(F.PROBE_PATH);
            let version = '';
            try {
                const fw = await client.get<FirmwareStatus>('/api/core/firmware/status');
                version = fw.product?.product_version ?? '';
            } catch {
                // reading the firmware status needs an extra privilege; not required
            }
            return `Connected${version ? `: OPNsense ${version}` : ''}`;
        } catch (err) {
            if (err instanceof ApiError && err.kind === 'forbidden') {
                throw new Error('Connected, but the API user lacks the privilege "Lobby: Dashboard".');
            }
            throw new Error(err instanceof ApiError ? describe(err) : errorMessage(err));
        } finally {
            client.close();
        }
    }
}

/** User-facing explanation of a connection-level failure. */
function describe(err: ApiError): string {
    switch (err.kind) {
        case 'auth':
            return `Authentication failed (${err.message}). Check the API key and secret (System > Access > Users > API keys).`;
        case 'tls':
            return err.message;
        case 'timeout':
            return `OPNsense did not answer in time (${err.message}).`;
        case 'noApi':
            return err.message;
        default:
            return `Cannot reach OPNsense: ${err.message}`;
    }
}

if (require.main !== module) {
    module.exports = (options: Partial<utils.AdapterOptions> | undefined) => new Opnsense(options);
} else {
    (() => new Opnsense())();
}
