import runpy
from pathlib import Path
import unittest

passed = runpy.run_path(str(Path(__file__).with_name('check-ltp-result.py')))['passed']


class Verdict(unittest.TestCase):
    def test_default_inventory(self):
        table = ['LTP first PASS', 'LTP second XFAIL',
                 'LTP summary pass=1 fail=0 xfail=1 xpass=0 total=2']
        self.assertTrue(passed(33, table, inventory=['second', 'first']))
        for inventory in ([], ['first'], ['first', 'third'], ['first', 'second', 'second']):
            self.assertFalse(passed(33, table, inventory=inventory))
        shortened = [table[0], 'LTP summary pass=1 fail=0 xfail=0 xpass=0 total=1']
        self.assertFalse(passed(33, shortened, inventory=['first', 'second']))

    def test_focused_receipt_requires_exact_passing_cases(self):
        expected = ('first', 'second')
        lines = ['LTP first PASS', 'LTP second PASS', 'LTP summary pass=2 fail=0 xfail=0 xpass=0 total=2']
        self.assertTrue(passed(33, lines, expected))
        self.assertFalse(passed(33, lines, ('first',)))
        self.assertFalse(passed(33, lines, ('first', 'other')))
        for status in ('XFAIL', 'XPASS'):
            table = [lines[0], 'LTP second ' + status, lines[2].replace('pass=2', 'pass=1').replace(status.lower() + '=0', status.lower() + '=1')]
            self.assertTrue(passed(33, table))
            self.assertFalse(passed(33, table, expected))

    def test_optional_xfail_receipt(self):
        header = 'LTP xfail-list /dev/null fd=3 bytes=0 errno=0'
        case = 'LTP first PASS'
        summary = 'LTP summary pass=1 fail=0 xfail=0 xpass=0 total=1'
        self.assertTrue(passed(33, [header, case, summary]))
        for prefix in ([header, header, case], [case, header], ['LTP xfail-list broken', case]):
            self.assertFalse(passed(33, [*prefix, summary]))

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
