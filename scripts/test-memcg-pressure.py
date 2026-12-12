import runpy
import unittest
from pathlib import Path


check = runpy.run_path(str(Path(__file__).with_name('check-memcg-pressure.py')))['check']


class PressureEvidence(unittest.TestCase):
    def setUp(self):
        self.rows = [f'[memcg-pressure] request={i} cpu=1 peer=2 victim=1 used={4096*i} end={4096*i} cycles=7 bound=8'
                     for i in (1, 2, 3)] + [
            '[memcg] memory.max reached: OOM kill (SIGKILL)',
            'MEMCG-LAUNCH-KILLED quota held after memory.max=max: child status 0x9',
            '[memcg-peer] PASS victim_tenant=5 domain=1 peer_tenant=6 domain=2 held_frames=1 unchanged_peer_kills=0']

    def test_complete(self):
        self.assertTrue(check(self.rows))

    def launch_rows(self, peer=2, victim=3, vt=5, pt=6, cycles=7, bound=8):
        samples = [row.replace('peer=2 victim=1', f'peer={peer} victim={victim}')
                   .replace('cycles=7 bound=8', f'cycles={cycles} bound={bound}')
                   for row in self.rows[:3]]
        return samples + self.rows[3:5] + [
            f'[memcg-peer] PASS victim_tenant={vt} domain={victim} peer_tenant={pt} '
            f'domain={peer} held_frames=1 unchanged_peer_kills=0']

    def test_launch_domains(self):
        rows = self.launch_rows()
        self.assertTrue(check(rows, require_launch_domains=True))
        for peer, victim in ((2, 1), (3, 2), (4, 3), (2, 4)):
            with self.subTest(peer=peer, victim=victim):
                other = self.launch_rows(peer, victim)
                self.assertFalse(check(other, require_launch_domains=True))
                for i in (0, 1, 2, -1):
                    mixed = rows.copy()
                    mixed[i] = other[i]
                    self.assertFalse(check(mixed, require_launch_domains=True))

    def test_launch_tenant_order_and_u64_limits(self):
        maximum = (1 << 64) - 1
        tenant_max = (1 << 48) - 1  # Core scheduler IDs are narrower than counters.
        rows = self.launch_rows(vt=tenant_max - 1, pt=tenant_max, cycles=maximum - 1, bound=maximum)
        self.assertTrue(check(rows, require_launch_domains=True))
        for vt, pt in ((0, 6), (1, 6), (5, 0), (5, 5), (6, 5),
                       (5, tenant_max + 1), (5, maximum + 1)):
            with self.subTest(vt=vt, pt=pt):
                self.assertFalse(check(self.launch_rows(vt=vt, pt=pt), require_launch_domains=True))
        self.assertFalse(check(self.launch_rows(bound=maximum + 1), require_launch_domains=True))

    def test_launch_oversized_numbers_return_false(self):
        rows = self.launch_rows()
        for i in (0, -1):
            tokens = rows[i].split()
            for j, token in enumerate(tokens):
                field, sep, _ = token.partition('=')
                if not sep:
                    continue
                for value in (str(1 << 64), '9' * 5000):
                    with self.subTest(row=i, token=j, field=field, digits=len(value)):
                        bad = rows.copy()
                        bad[i] = ' '.join(tokens[:j] + [f'{field}={value}'] + tokens[j+1:])
                        self.assertFalse(check(bad, require_launch_domains=True))

    def test_reap_requires_sigkill(self):
        for i, line in ((3, self.rows[3].replace('SIGKILL', 'SIGTERM')),
                        (4, 'MEMCG-LAUNCH-KILLED'), (4, self.rows[4].replace('0x9', '0xf'))):
            self.assertFalse(check(self.rows[:i] + [line] + self.rows[i+1:]))

    def test_weight_lifecycle(self):
        ap = '[memcg-weight] peer retained 800 at all three pressure samples'
        victim = 'MEMCG-WEIGHT victim retained 40 after reap'
        peer = 'MEMCG-PEER-WEIGHT new session default 100, configured 700 retained'
        seq = self.rows[:3] + [ap] + self.rows[3:5] + [victim, peer, self.rows[-1]]
        self.assertTrue(check(seq, True))
        self.assertTrue(check(self.rows[:5] + [victim, ap, peer, self.rows[-1]], True))
        for i in (3, 6, 7):
            for replace in ([], [seq[i], seq[i]], [seq[i] + ' extra']):
                self.assertFalse(check(seq[:i] + replace + seq[i+1:], True))
        self.assertFalse(check(self.rows, True))
        self.assertFalse(check(seq[:6] + [peer, victim, seq[-1]], True))
        self.assertFalse(check([ap] + seq[:3] + seq[4:], True))

    def test_post_reap_receipts(self):
        parent = 'MEMCG-LAUNCH-REUSED 32 MiB after reap, peer mapping intact'
        peer = 'MEMCG-PEER-READBACK 1024 pages charged, validated and released'
        current = 'MEMCG-PEER-CURRENT before=4096 peak=4202496 after=8192'
        seq = self.rows[:-1] + [parent, current, peer, self.rows[-1]]
        self.assertTrue(check(seq, require_post_reap=True))
        for receipt in (parent, current, peer):
            i = seq.index(receipt)
            rest = seq[:i] + seq[i+1:]
            for replacement in ([], [receipt, receipt], [receipt.split()[0]], [receipt + ' extra']):
                with self.subTest(receipt=receipt, replacement=replacement):
                    self.assertFalse(check(seq[:i] + replacement + seq[i+1:], require_post_reap=True))
            for j in range(len(rest) + 1):
                if j != i:
                    self.assertFalse(check(rest[:j] + [receipt] + rest[j:], require_post_reap=True))
        for bad_current in (current.replace('4202496', '4202495'),
                            current.replace('before=4096', 'before=8193'),
                            current.replace('4202496', '9223372036854775808')):
            self.assertFalse(check([bad_current if r == current else r for r in seq],
                                   require_post_reap=True))
        for bad in ('MEMCG-LAUNCH-FAIL', 'MEMCG-LAUNCH-UNLIMITED no quota: child status 0',
                    'MEMCG-LAUNCH-REUS', 'MEMCG-PEER-READBACK 1023 pages', peer):
            self.assertFalse(check(seq + [bad], require_post_reap=True))
            self.assertTrue(check(seq + [bad]))  # historical mode

    def test_strict_archive_rejects_impossible_peer_receipts(self):
        rows = (Path(__file__).resolve().parents[1] / 'docs/evidence' /
                'memcg-peer-333e83f/events.txt').read_text().splitlines()
        self.assertTrue(check(rows, True, True))
        self.assertTrue(check(rows))
        self.assertFalse(check(rows, require_launch_domains=True))
        current = next(i for i, row in enumerate(rows) if row.startswith('MEMCG-PEER-CURRENT'))
        weight = next(i for i, row in enumerate(rows) if row.startswith('MEMCG-PEER-WEIGHT'))
        readback = next(i for i, row in enumerate(rows) if row.startswith('MEMCG-PEER-READBACK'))
        for field, delta in [('before', -1), ('peak', 1), ('after', -1)]:
            with self.subTest(field=field):
                bad = rows.copy()
                fields = bad[current].split()
                for i, token in enumerate(fields):
                    if token.startswith(field + '='):
                        fields[i] = f'{field}={int(token.split("=")[1]) + delta}'
                bad[current] = ' '.join(fields)
                self.assertFalse(check(bad, True, True))
        for other in (current, readback):
            with self.subTest(swap=other):
                bad = rows.copy()
                bad[weight], bad[other] = bad[other], bad[weight]
                self.assertFalse(check(bad, True, True))

    def test_invalid_measurement(self):
        for i, old, new in [(0, 'peer=2', 'peer=1'), (1, 'peer=2', 'peer=3'),
                            (1, 'used=8192', 'used=4097'), (2, 'end=12288', 'end=12000'),
                            (1, 'cycles=7', 'cycles=8'), (2, 'bound=8', 'bound=12'),
                            (-1, 'domain=2', 'domain=3'), (-1, 'peer_tenant=6', 'peer_tenant=5')]:
            with self.subTest(old=old, new=new):
                rows = self.rows.copy()
                self.assertIn(old, rows[i])
                rows[i] = rows[i].replace(old, new)
                self.assertFalse(check(rows))

    def test_missing_duplicate_or_early_oom(self):
        for i in range(len(self.rows)):
            self.assertFalse(check(self.rows[:i] + self.rows[i+1:]))
            self.assertFalse(check(self.rows[:i] + [self.rows[i]] + self.rows[i:]))
        self.assertFalse(check(self.rows[:2] + self.rows[3:4] + self.rows[2:3] + self.rows[4:]))


if __name__ == '__main__':
    unittest.main()
