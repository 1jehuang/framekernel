"""Offline controls for the fixed four-vCPU boot topology; no guest required."""
from pathlib import Path
import runpy
import unittest

passed = runpy.run_path(str(Path(__file__).with_name('check-ap-access-readback.py')))['passed']


class ApReadback(unittest.TestCase):
    def test_complete_topology_and_policy(self):
        for bits in range(4):
            rows = [f'AP access readback: apic={cpu} bits={bits}'.encode() for cpu in (3, 1, 2)]
            marker = b'[rust-kernel] P0 usercopy regression: RO/supervisor rejection + RW copy + cross-page EFAULT passed; smap='
            on, off = b'on, stray user read faulted', b'unsupported'
            verdict = marker + (on if bits & 2 else off)
            serial = b'boot diagnostic\r\n' + b'\r\n'.join(rows + [verdict])
            self.assertTrue(passed(serial, bits))
            # A serial collision must not hide an extra CPU or probe result.
            for damaged in (rows[0], marker + (off if bits & 2 else on)):
                with self.subTest(bits=bits, damaged=damaged):
                    self.assertFalse(passed(serial + b'\nconsole: ' + damaged, bits))
            for pos in range(len(rows)):
                early = rows[:pos] + [verdict] + rows[pos:]
                self.assertFalse(passed(b'\n'.join(early), bits))
            self.assertFalse(passed(serial.replace(verdict, b''), bits))
            self.assertFalse(passed(serial.replace(verdict, marker + (off if bits & 2 else on)), bits))
            self.assertFalse(passed(serial + b'\n' + verdict, bits))
            for other in set(range(4)) - {bits}:
                self.assertFalse(passed(serial, other))
            for cpu in (0, 2, 4):
                with self.subTest(bits=bits, substituted=cpu):
                    self.assertFalse(passed(serial.replace(b'apic=1', f'apic={cpu}'.encode()), bits))
            self.assertFalse(passed(b'\n'.join(rows[:2] + [verdict]), bits))
            self.assertFalse(passed(serial + b'\n' + rows[1], bits))
            self.assertFalse(passed(serial.replace(rows[1], rows[1][:-1] + b'9'), bits))


if __name__ == '__main__':
    unittest.main()
