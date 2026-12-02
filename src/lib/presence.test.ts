import { expect } from 'chai';
import { collectSightings, PresenceTracker } from './presence';

describe('presence', () => {
    it('merges leases and ARP per MAC', () => {
        const s = collectSightings(
            [{ mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', hostname: 'tv', interface: 'lan', expires: 1000 }],
            [{ mac: 'AA:BB:CC:DD:EE:01', ip: '10.0.0.6', intf: 'vtnet0', hostname: '' }],
        );
        expect(s.get('aa:bb:cc:dd:ee:01')).to.deep.equal({
            mac: 'aa:bb:cc:dd:ee:01',
            ip: '10.0.0.6',
            hostname: 'tv',
            interface: 'lan',
            leaseEnds: 1000,
            online: true,
        });
    });

    it('maps the ARP device to the interface id and takes the ARP host name', () => {
        const s = collectSightings(
            [],
            [{ mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.6', intf: 'vtnet0', hostname: 'nas.lan' }],
            new Map([['vtnet0', 'lan']]),
        );
        expect(s.get('aa:bb:cc:dd:ee:01')).to.include({ interface: 'lan', hostname: 'nas.lan', online: true });
    });

    it('a lease alone is not online', () => {
        const s = collectSightings([{ mac: 'aa:bb:cc:dd:ee:02', ip: '10.0.0.7' }], []);
        expect(s.get('aa:bb:cc:dd:ee:02')!.online).to.equal(false);
    });

    it('ignores permanent (own) and expired ARP entries and invalid MACs', () => {
        const s = collectSightings(
            [],
            [
                { mac: 'aa:bb:cc:dd:ee:02', permanent: true },
                { mac: 'aa:bb:cc:dd:ee:03', expired: true },
                { mac: 'bogus' },
            ],
        );
        expect(s.size).to.equal(0);
    });

    it('keeps a device present during the grace period', () => {
        const t = new PresenceTracker(60_000);
        expect(t.update('m', true, 0).present).to.equal(true);
        expect(t.inGrace('m', 30_000)).to.equal(true);
        expect(t.update('m', false, 59_000).present).to.equal(true);
        expect(t.update('m', false, 61_000).present).to.equal(false);
        expect(t.update('m', false, 61_000).lastSeen).to.equal(0);
        expect(t.inGrace('m', 61_000)).to.equal(false);
    });

    it('is absent without a sighting, and seeding survives restarts', () => {
        const t = new PresenceTracker(60_000);
        expect(t.update('x', false, 1000).present).to.equal(false);
        t.seed('y', 50_000, '10.0.0.9');
        expect(t.update('y', false, 100_000).present).to.equal(true);
        expect(t.ipOf('y')).to.equal('10.0.0.9');
        t.noteIp('y', '10.0.0.10');
        expect(t.ipOf('y')).to.equal('10.0.0.10');
    });

    it('with no grace period follows the current sighting only', () => {
        const t = new PresenceTracker(0);
        expect(t.update('m', true, 5).present).to.equal(true);
        expect(t.update('m', false, 6).present).to.equal(false);
    });
});
