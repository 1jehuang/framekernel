"""Offline fixtures for the guest PCID fallback receipt. No KVM required."""
import runpy
import unittest
from pathlib import Path

passed = runpy.run_path(str(Path(__file__).with_name('check-noinvpcid-log.py')))['passed']
CAP = b'[rust-kernel] PCID: on (per-root NOFLUSH CR3 switches) (cpuid.1:ecx.pcid=1 invpcid=0 cr3[11:0]=0x0)\r\n'
RESULT = b"[rust-kernel] pcid-recycle ok: 8 reissued PCIDs read only their new owner's frame (8 tries)\r\n"


class PcidReceipt(unittest.TestCase):
    def test_panic_invalidates_even_a_completed_probe(self):
        panic = b'[rust-kernel] PANIC: guest assertion failed\r\n'
        for enabled in (False, True):
            cap = CAP.replace(b'invpcid=0', b'invpcid=1') if enabled else CAP
            for log in (panic + cap + RESULT, cap + panic + RESULT, cap + RESULT + panic,
                        cap + RESULT + b"partial UART line" + panic):
                with self.subTest(enabled=enabled, log=log):
                    self.assertFalse(passed(log, invpcid=enabled))

    def test_native_and_fallback_receipts_are_not_interchangeable(self):
        native = CAP.replace(b'invpcid=0', b'invpcid=1')
        self.assertTrue(passed(native + RESULT, invpcid=True))
        self.assertFalse(passed(CAP + RESULT, invpcid=True))
        for enabled in (False, True):
            self.assertFalse(passed(native + CAP + RESULT, invpcid=enabled))

    def test_configuration_and_order(self):
        self.assertTrue(passed(CAP + b'other diagnostic\r\n' + RESULT))
        for bad in (CAP, RESULT, RESULT + CAP, CAP * 2 + RESULT, CAP + RESULT * 2,
                    CAP.replace(b'invpcid=0', b'invpcid=1') + RESULT,
                    CAP.replace(b'NOFLUSH', b'unknown') + RESULT,
                    CAP + RESULT.replace(b'ok:', b'skipped:')):
            with self.subTest(bad=bad):
                self.assertFalse(passed(bad))

    def test_probe_bounds(self):
        for reused in (0, 1, 7, 8, 9, 64):
            for tries in (0, 1, 7, 8, 63, 64, 65):
                with self.subTest(reused=reused, tries=tries):
                    line = RESULT.replace(b'8 reissued', f'{reused} reissued'.encode())
                    line = line.replace(b'8 tries', f'{tries} tries'.encode())
                    expected = (reused == 8 and 8 <= tries <= 64) or (tries == 64 and 1 <= reused <= 8)
                    self.assertEqual(passed(CAP + line), expected)

    def test_cr3_low_bits_use_guest_encoding(self):
        for field in (b'0', b'a', b'10', b'fff', b'1000', b'000', b'0a', b'-1'):
            with self.subTest(field=field):
                self.assertEqual(passed(CAP.replace(b'0x0)', b'0x' + field + b')') + RESULT),
                                 field in (b'0', b'a', b'10', b'fff'))


if __name__ == '__main__':
    unittest.main()
