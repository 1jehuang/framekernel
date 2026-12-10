"""Replay actual local receipts and ensure damaged evidence fails closed."""
import runpy
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
report = runpy.run_path(str(ROOT / 'scripts/report-worker-peer.py'))
summarize = report['summarize']
receipt = (ROOT / 'docs/evidence/worker-quota-peer-qemu.txt').read_text()


class Receipts(unittest.TestCase):
    def test_quota_cleanup_matches_held_limit(self):
        accepted = runpy.run_path(str(ROOT / 'scripts/check-quota-cleanup.py'))['accepted']
        log = (ROOT / 'docs/evidence/quota-cleanup-9c5b2c3.txt').read_bytes()
        self.assertTrue(accepted(log))
        rows = [r for r in log.splitlines(keepends=True) if r.startswith(b'quota ')]
        for row in rows:
            self.assertFalse(accepted(log.replace(row, b'')))
            self.assertFalse(accepted(log.replace(row, row + row)))
        self.assertFalse(accepted(log.replace(rows[0] + rows[1], rows[1] + rows[0])))
        self.assertFalse(accepted(log.replace(b'1048576 blocks', b'1048575 blocks')))
        self.assertFalse(accepted(log.replace(b'bytes=4294967296', b'bytes=4294967297')))

    def test_thousand_sample_tail_boundary(self):
        text = (ROOT / 'docs/evidence/worker-quota-peer-1000-isolated-first.txt').read_text()
        isolated, pressure = text.split('PEER-BEGIN phase=pressure')
        rpc = r'(PEER-RPC worker=\d+ id=(\d+) ok=1 ns=)\d+'
        isolated = re.sub(rpc, lambda m: m[1] + '100', isolated)
        for slow_calls, slow_ns, p99, passes in [(10, 201, 100, True),
                                                  (11, 200, 200, True),
                                                  (11, 201, 201, False)]:
            with self.subTest(slow_calls=slow_calls, slow_ns=slow_ns):
                # Put the slow calls first: the result must use sorted times,
                # not the 990th call in receipt order.
                arm = re.sub(rpc, lambda m: m[1] + str(slow_ns if int(m[2]) <= slow_calls else 100), pressure)
                data = report['observations'](isolated + 'PEER-BEGIN phase=pressure' + arm, 1000)
                self.assertEqual(data['pressure'], (100, p99, slow_ns))
                self.assertEqual(report['within_peer_budget'](data), passes)

    def test_even_sample_p50_is_an_observed_latency(self):
        text = re.sub(r'(PEER-RPC worker=\d+ id=(\d+) ok=1 ns=)\d+',
                      lambda m: m[1] + str(int(m[2]) * 100), receipt)
        for phase in report['observations'](text).values():
            self.assertEqual(phase, (1600, 3200, 3200))

    def test_retained_tail_comparisons(self):
        for suffix, order, want in [('', 'isolated-first', False),
                                    ('-isolated-first', 'isolated-first', True),
                                    ('-pressure-first', 'pressure-first', True)]:
            with self.subTest(suffix=suffix):
                text = (ROOT / f'docs/evidence/worker-quota-peer-1000{suffix}.txt').read_text()
                data = report['observations'](text, 1000, order)
                self.assertEqual(report['within_peer_budget'](data), want)
                with self.assertRaises(ValueError):
                    report['observations'](text, 1000, 'pressure-first' if order == 'isolated-first' else 'isolated-first')

    def test_replay(self):
        self.assertEqual(len(summarize(receipt)), 2)
        for count in (0, 31, 33, 10000):
            with self.subTest(count=count), self.assertRaises(ValueError):
                summarize(receipt, count)

    def test_pressure_worker_identity(self):
        before, pressure = receipt.split('PEER-BEGIN phase=pressure')
        owner = re.search(r'PEER-LIMIT edge=0 pid=(\d+)', before)[1]
        controller = re.search(r'PEER-REAP phase=pressure pid=(\d+)', pressure)[1]
        for pid in (owner, controller):
            damaged = re.sub(r'PEER-RPC worker=\d+', f'PEER-RPC worker={pid}', pressure)
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                summarize(before + 'PEER-BEGIN phase=pressure' + damaged)

    def test_reject(self):
        for old, new in [('worker=3001', 'worker=3０01'), ('id=2 ok', 'id=1 ok'), ('edge=1', 'edge=0'),
                         ('PEER-PASS', ''), ('ok=1', 'ok=0'),
                         ('PEER-BEGIN phase=pressure', 'PEER-BEGIN phase=isolated')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                summarize(receipt.replace(old, new, 1))


if __name__ == '__main__':
    unittest.main()
