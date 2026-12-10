import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

accepted = runpy.run_path(str(Path(__file__).with_name('check-thaw-billing.py')))['accepted']
LOG = b'''BILL busy parent wall_us=150000 usage_us=150000
BILL parent idle_delta_us=140
BILL thaw elapsed_us=1000000 ledger_delta_us=500
BILL busy restored wall_us=150000 usage_us=150000
BILL parent after reap delta_us=150500
THAW-BILL-PASS
'''


class Ledger(unittest.TestCase):
    def test_cli_requires_exactly_one_readable_receipt(self):
        cmd = [sys.executable, Path(__file__).with_name('check-thaw-billing.py')]
        with tempfile.TemporaryDirectory() as tmp:
            good, missing = Path(tmp) / 'receipt', Path(tmp) / 'missing'
            good.write_bytes(LOG)
            for paths, code in [([], 2), ([missing], 1), ([good, missing], 2), ([good], 0)]:
                result = subprocess.run(cmd + paths, capture_output=True)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertNotIn(b'Traceback', result.stderr)
                self.assertEqual(result.stdout, b'')

    def test_guest_long_encoding(self):
        for elapsed, expected in [(b'9223372036854775807', True),
                                  (b'9223372036854775808', False),
                                  (b'01000000', False)]:
            with self.subTest(elapsed=elapsed):
                self.assertEqual(accepted(LOG.replace(b'elapsed_us=1000000',
                                                      b'elapsed_us=' + elapsed)), expected)

    def test_fractional_tolerance_boundary(self):
        for role in (b'parent', b'restored'):
            original = role + b' wall_us=150000 usage_us=150000'
            for usage, ok in ((105000, False), (105001, True), (195001, True), (195002, False)):
                row = role + f' wall_us=150001 usage_us={usage}'.encode()
                sample = LOG.replace(original, row).replace(b'delta_us=150500', b'delta_us=200000')
                with self.subTest(role=role, usage=usage):
                    self.assertEqual(accepted(sample), ok)

    def test_bounds(self):
        self.assertTrue(accepted(LOG))
        for bad in [LOG.replace(b'=150500', b'=150499'), LOG.replace(b'=140', b'=501'),
                    LOG.replace(b'=1000000', b'=949999'), LOG.split(b'BILL thaw')[0],
                    LOG + b'THAW-BILL-PASS\n', LOG.replace(b'=150000', b'=-1')]:
            self.assertFalse(accepted(bad))


if __name__ == '__main__':
    unittest.main()
