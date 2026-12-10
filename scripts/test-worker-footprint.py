"""Replay the measured footprint transcript, varying one observation at a time."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
RECEIPT = HERE.parent / 'docs/evidence/worker-footprint-365e8cd.txt'


class FootprintReplay(unittest.TestCase):
    def check(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial.log'
            path.write_text(text)
            return subprocess.run([sys.executable, HERE / 'check-worker-footprint.py', path],
                                  capture_output=True, text=True)

    def test_measured(self):
        result = self.check(RECEIPT.read_text())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('reaped_retained,2,4034,163,84,65911,0,259,3775,2', result.stdout.splitlines())

    def test_rejections(self):
        rows = RECEIPT.read_text().splitlines()
        rpc = next(i for i, line in enumerate(rows) if 'id=2 ok' in line)
        for label, replacement, diagnostic in (
            ('early tree', [rows[rpc+1], rows[rpc]], 'out-of-order'),
            ('foreign controller', [rows[rpc].replace('120', '121'), rows[rpc+1]], 'controller change'),
            ('wrong partition', [rows[rpc], rows[rpc+1].replace('zero=259 ', 'zero=258 ')], 'ambiguous tree census'),
        ):
            with self.subTest(label=label):
                result = self.check('\n'.join(rows[:rpc] + replacement + rows[rpc+2:]))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_guest_counters_require_ascii_digits(self):
        receipt = RECEIPT.read_text()
        for text, replacement in [('roots=2', 'roots=２'), ('frames=', 'frames=０')]:
            with self.subTest(field=text):
                self.assertIn(text, receipt)
                result = self.check(receipt.replace(text, replacement, 1))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')

    def test_worker_failure_overrides_pass(self):
        rows = RECEIPT.read_text().splitlines()
        failure = 'LIVE-WORKER-FAIL line=64 Device or resource busy'
        for i in (0, rows.index('FOOTPRINT-PASS'), len(rows)):
            result = self.check('\n'.join(rows[:i] + [failure] + rows[i:]))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('worker reported failure', result.stderr)
            self.assertEqual(result.stdout, '')


if __name__ == '__main__':
    unittest.main()
