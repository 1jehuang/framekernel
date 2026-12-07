import runpy
from pathlib import Path
import unittest

passed = runpy.run_path(str(Path(__file__).with_name('check-ltp-result.py')))['passed']


class Verdict(unittest.TestCase):
    def test_guest_exit_and_table(self):
        case = 'LTP link_hard   PASS'
        summary = 'LTP summary pass=1 fail=0 xfail=0 xpass=0 total=1'
        self.assertTrue(passed(33, [case, summary]))
        for rc, lines in [(35, [case, summary]), (124, [case, summary]),
                          (33, [summary]), (33, [case, case, summary]),
                          (33, [case]), (33, [case, summary, summary]),
                          (33, [case.replace('PASS', 'FAIL'), summary])]:
            with self.subTest(rc=rc, lines=lines):
                self.assertFalse(passed(rc, lines))


if __name__ == '__main__':
    unittest.main()
