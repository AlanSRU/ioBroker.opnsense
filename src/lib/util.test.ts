import { expect } from 'chai';
import {
    clamp,
    cpuUsageFromTop,
    ipv4ToNumber,
    leadingNumber,
    macId,
    normalizeMac,
    parseLoadAvg,
    parseUptime,
    RateTracker,
    sanitizeId,
    splitCidr,
    TaskQueue,
    toBool,
    toNumber,
    toStr,
} from './util';

describe('util', () => {
    describe('toNumber', () => {
        it('treats "not reported" as undefined, never 0', () => {
            for (const v of [null, undefined, '', '  ', true, false, NaN, Infinity, [], {}, 'abc']) {
                expect(toNumber(v), JSON.stringify(v)).to.equal(undefined);
            }
        });
        it('keeps genuine zeros and numeric strings', () => {
            expect(toNumber(0)).to.equal(0);
            expect(toNumber('0')).to.equal(0);
            expect(toNumber('1500')).to.equal(1500);
            expect(toNumber(-2.5)).to.equal(-2.5);
        });
    });

    it('toStr only passes real strings', () => {
        expect(toStr(null)).to.equal(undefined);
        expect(toStr(5)).to.equal(undefined);
        expect(toStr('')).to.equal('');
    });

    it('toBool reads booleans and the 1/0 forms of OPNsense', () => {
        expect(toBool(true)).to.equal(true);
        expect(toBool('1')).to.equal(true);
        expect(toBool(1)).to.equal(true);
        expect(toBool('0')).to.equal(false);
        expect(toBool(0)).to.equal(false);
        expect(toBool(false)).to.equal(false);
        for (const v of [null, undefined, '', 'yes', 2]) {
            expect(toBool(v), JSON.stringify(v)).to.equal(undefined);
        }
    });

    it('leadingNumber reads values with units and rejects "~"', () => {
        expect(leadingNumber('0.5 ms')).to.equal(0.5);
        expect(leadingNumber('12.0 %')).to.equal(12);
        expect(leadingNumber('10000000000 bit/s')).to.equal(1e10);
        expect(leadingNumber(3)).to.equal(3);
        for (const v of ['~', '', null, 'ms', NaN]) {
            expect(leadingNumber(v), JSON.stringify(v)).to.equal(undefined);
        }
    });

    it('splitCidr separates address and prefix', () => {
        expect(splitCidr('10.41.0.1/24')).to.deep.equal({ address: '10.41.0.1', prefix: 24 });
        expect(splitCidr('fd00::1')).to.deep.equal({ address: 'fd00::1', prefix: undefined });
        expect(splitCidr('')).to.deep.equal({});
        expect(splitCidr(null)).to.deep.equal({});
    });

    describe('parseUptime', () => {
        it('parses the clock form', () => {
            expect(parseUptime('00:04:55')).to.equal(295);
            expect(parseUptime('123:00:01')).to.equal(123 * 3600 + 1);
        });
        it('parses days in any language', () => {
            expect(parseUptime('3 days, 04:12:05')).to.equal(3 * 86400 + 4 * 3600 + 12 * 60 + 5);
            expect(parseUptime('1 day, 00:00:10')).to.equal(86410);
            expect(parseUptime('2 Tage, 01:00:00')).to.equal(2 * 86400 + 3600);
        });
        it('returns undefined for nothing recognisable', () => {
            for (const v of ['', 'n/a', '3 days', null, 42]) {
                expect(parseUptime(v), JSON.stringify(v)).to.equal(undefined);
            }
        });
    });

    it('parseLoadAvg splits the load string', () => {
        expect(parseLoadAvg('0.30, 0.25, 0.12')).to.deep.equal([0.3, 0.25, 0.12]);
        expect(parseLoadAvg(undefined)).to.deep.equal([]);
    });

    it('cpuUsageFromTop reads the idle share of the CPU line', () => {
        const headers = [
            'last pid: 13254;  load averages:    0.30,    0.25,    0.12  up 0+00:04:58    06:24:39',
            'CPU:  0.4% user,  0.0% nice,  0.0% system,  0.0% interrupt, 99.6% idle',
        ];
        expect(cpuUsageFromTop(headers)).to.equal(0.4);
        expect(cpuUsageFromTop(['CPU: 75.5% idle'])).to.equal(24.5);
        expect(cpuUsageFromTop(['nothing'])).to.equal(undefined);
        expect(cpuUsageFromTop(undefined)).to.equal(undefined);
    });

    describe('ipv4ToNumber', () => {
        it('converts dotted IPv4 addresses and rejects the rest', () => {
            expect(ipv4ToNumber('10.0.0.1')).to.equal(167772161);
            expect(ipv4ToNumber('255.255.255.255')).to.equal(4294967295);
            for (const v of ['10.0.0.256', '10.0.0', 'fe80::1', '', null, 5]) {
                expect(ipv4ToNumber(v), JSON.stringify(v)).to.equal(undefined);
            }
        });
    });

    it('normalizeMac accepts common spellings and rejects junk', () => {
        expect(normalizeMac('AA-BB-CC-DD-EE-FF')).to.equal('aa:bb:cc:dd:ee:ff');
        expect(normalizeMac('aabb.ccdd.eeff')).to.equal('aa:bb:cc:dd:ee:ff');
        expect(normalizeMac('aa:bb:cc')).to.equal('');
        expect(normalizeMac(42)).to.equal('');
        expect(macId('aa:bb:cc:dd:ee:ff')).to.equal('aa_bb_cc_dd_ee_ff');
    });

    it('sanitizeId keeps only safe characters', () => {
        expect(sanitizeId('dpinger/WAN_DHCP')).to.equal('dpinger_WAN_DHCP');
        expect(sanitizeId('a.b*c')).to.equal('a_b_c');
        expect(sanitizeId('...')).to.equal('_');
    });

    it('clamp enforces limits and falls back on garbage', () => {
        expect(clamp(1, 5, 10, 7)).to.equal(5);
        expect(clamp(99, 5, 10, 7)).to.equal(10);
        expect(clamp('8', 5, 10, 7)).to.equal(8);
        expect(clamp('x', 5, 10, 7)).to.equal(7);
        expect(clamp(undefined, 5, 10, 7)).to.equal(7);
    });

    describe('RateTracker', () => {
        it('computes bit/s from byte counters', () => {
            const r = new RateTracker();
            expect(r.bitsPerSecond('a', 1000, 0)).to.equal(undefined);
            expect(r.bitsPerSecond('a', 2000, 1000)).to.equal(8000);
        });
        it('skips counter resets and clock stalls', () => {
            const r = new RateTracker();
            r.bitsPerSecond('a', 5000, 0);
            expect(r.bitsPerSecond('a', 100, 1000)).to.equal(undefined);
            expect(r.bitsPerSecond('a', 200, 1000)).to.equal(undefined);
            expect(r.bitsPerSecond('a', undefined, 2000)).to.equal(undefined);
        });
        it('forgets removed entities', () => {
            const r = new RateTracker();
            r.bitsPerSecond('x.rx', 1000, 0);
            r.forget('x.');
            expect(r.bitsPerSecond('x.rx', 2000, 1000)).to.equal(undefined);
        });
    });

    describe('TaskQueue', () => {
        it('runs one task at a time and lets urgent tasks go before waiting ones', async () => {
            const q = new TaskQueue();
            const order: string[] = [];
            let active = 0;
            const task = (name: string) => async (): Promise<string> => {
                active++;
                expect(active, 'tasks overlap').to.equal(1);
                await new Promise(r => setTimeout(r, 5));
                order.push(name);
                active--;
                return name;
            };
            const done = Promise.all([
                q.run(task('poll1')),
                q.run(task('poll2')),
                q.run(task('poll3')),
                q.run(task('command'), true),
            ]);
            expect(await done).to.deep.equal(['poll1', 'poll2', 'poll3', 'command']);
            expect(order).to.deep.equal(['poll1', 'command', 'poll2', 'poll3']);
        });

        it('passes a failure to its caller and carries on', async () => {
            const q = new TaskQueue();
            const failed = q.run(() => Promise.reject(new Error('boom')));
            const next = q.run(() => Promise.resolve(2));
            await failed.then(
                () => expect.fail('should reject'),
                (e: Error) => expect(e.message).to.equal('boom'),
            );
            expect(await next).to.equal(2);
        });
    });
});
