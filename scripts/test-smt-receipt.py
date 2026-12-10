import runpy
from pathlib import Path
import unittest

check = runpy.run_path(str(Path(__file__).with_name('check-smt-receipt.py')))['check']
A = '[rust-kernel] P1.4 core-sched: CPU 0 + sibling CPU 1 (2 threads/core): tenant 3 held off while tenant 2 owned the core, ran after release (waits=1, leaked claims=0)'
B = "[rust-kernel] P1.4 core-sched concurrent: tenant 4 held CPU 0's core while tenant 5 ran Ring 3 on CPU 2 (session tenant 6; owners 4/5, leaked claims=0)"


class Receipt(unittest.TestCase):
    def test_core_owner_width(self):
        for value in ((1 << 48) - 1, 1 << 48):
            for receipt in [A.replace('tenant 3', f'tenant {value}') + '\n' + B,
                            A + '\n' + B.replace('tenant 5', f'tenant {value}')
                                        .replace('owners 4/5', f'owners 4/{value}')]:
                with self.subTest(value=value, receipt=receipt):
                    if value == 1 << 48:
                        with self.assertRaisesRegex(ValueError, 'ownership word'):
                            check(receipt)
                    else:
                        check(receipt)

    def test_control_bytes_do_not_frame_serial_records(self):
        for separator in ('\r', '\v', '\f', '\x1c'):
            with self.subTest(separator=separator), self.assertRaises(ValueError):
                check(A + separator + B)

    def test_relationships(self):
        text = '\r\n'.join([A, B])
        check(text)
        for old, new in [('owners 4/5', 'owners 5/4'), ('session tenant 6', 'session tenant 5'),
                         ('CPU 2 (session', 'CPU 1 (session'), ('tenant 3 held', 'tenant 2 held'),
                         ('waits=1', 'waits=0'), ('tenant 3 held', 'tenant 0 held'),
                         ('claims=0', 'claims=1'), (A, A+'\n'+A), (B, '')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                check(text.replace(old, new))


if __name__ == '__main__':
    unittest.main()
