"""Replay actual local receipts and ensure damaged evidence fails closed."""
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
report = runpy.run_path(str(ROOT / 'scripts/report-worker-peer.py'))
summarize = report['summarize']
receipt = (ROOT / 'docs/evidence/worker-quota-peer-qemu.txt').read_text()


class Receipts(unittest.TestCase):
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

    def test_reject(self):
        for old, new in [('id=2 ok', 'id=1 ok'), ('edge=1', 'edge=0'),
                         ('PEER-PASS', ''), ('ok=1', 'ok=0'),
                         ('PEER-BEGIN phase=pressure', 'PEER-BEGIN phase=isolated')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                summarize(receipt.replace(old, new, 1))


if __name__ == '__main__':
    unittest.main()
