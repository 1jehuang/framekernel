import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name('check-nmi-receipt.py')))['check']
rows = [b'IPI: taken on own IST2 by 1/1 APs (kernel context)',
        b'hammer: status=0 nmis=20 ring3=2 gs_window=2 at_syscall_entry=1 gs_bad=0 gs_none=0',
        b'totals: 101 taken, 3 in Ring 3', b'paranoid GS: window=5 at_syscall_entry=2 bad=0 none=0']


def serial(records):
    return b''.join(b'[rust-kernel] P0.5 NMI ' + row + b'\r\n' for row in records)


class Receipt(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(check(serial(rows)), (101, 3))

    def test_bad_evidence(self):
        good = serial(rows)
        for bad in [serial(rows + rows[-1:]), serial(rows[:-1]), serial(rows[::-1]),
                    good.replace(b'gs_bad=0', b'gs_bad=1'), good.replace(b'none=0\r', b'none=01\r'),
                    good.replace(b'nmis=20', b'nmis=102'), good.replace(b'ring3=2', b'ring3=4'),
                    good.replace(b'gs_window=2', b'gs_window=6'), good.replace(b'entry=1', b'entry=3')]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                check(bad)


if __name__ == '__main__':
    unittest.main()
