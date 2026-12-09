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
        for old, new in [('id=2 ok', 'id=1 ok'), ('edge=1', 'edge=0'),
                         ('PEER-PASS', ''), ('ok=1', 'ok=0'),
                         ('PEER-BEGIN phase=pressure', 'PEER-BEGIN phase=isolated')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                summarize(receipt.replace(old, new, 1))


if __name__ == '__main__':
    unittest.main()
