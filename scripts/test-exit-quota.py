import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name('check-exit-quota.py')))['check']
GOOD = b'EXIT-QUOTA-PASS child=10->3 parent-before/live/reaped=8/8/8 after-parent-unlink=10\r\n'


class Receipts(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(check(GOOD), GOOD.strip().decode())

    def test_invalid(self):
        for data in (b'', GOOD + GOOD, GOOD[:30], GOOD + b'QUOTA-FAIL', GOOD.replace(b'->3', b'->4'), GOOD.replace(b'/8/8', b'/7/8'), GOOD.replace(b'unlink=10', b'unlink=8')):
            with self.subTest(data=data), self.assertRaises(ValueError):
                check(data)


if __name__ == '__main__':
    unittest.main()
