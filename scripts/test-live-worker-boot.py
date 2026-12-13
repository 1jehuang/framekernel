"""Offline CLI tests for the live-worker serial boot receipts."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECKER = Path(__file__).with_name('check-live-worker-boot.py')
PROTECTED = [
    '[rust-kernel] tenant memory quota: Firmware(131072)',
    '[rust-kernel] memcg launch quota: 131072 frames',
    '[rust-kernel] IOMMU: VT-d unit at 0xfed90000 interrupt remapping on '
    '(256 IRTEs, all blocked; compat format blocked)',
    '[rust-kernel] IOMMU: VT-d unit 0 at 0xfed90000 translating '
    '(4-level, include_all=false, 1 fault regs)',
    '[rust-kernel] IOMMU ok: VT-d blocked NVMe DMA to unmapped frame (1 fault(s) recorded)',
    '[rust-kernel] acceptance entering /bin/snap_host_worker heap=3981K',
]
REFUSED = ['[rust-kernel] UEFI handoff failed: RkMemMax required']


class BootReceipt(unittest.TestCase):
    def check(self, mode, rows, *, valid=False):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'serial.log'
            log.write_bytes(''.join(row + '\r\n' for row in rows).encode())
            result = subprocess.run(
                [sys.executable, str(CHECKER), mode, str(log)],
                capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(result.returncode == 0, valid, result)

    def test_minimal_and_interleaved(self):
        self.check('protected', PROTECTED, valid=True)
        self.check('refused', REFUSED, valid=True)
        self.check('protected', ['Form handback: SysV probe passed', PROTECTED[0],
                                 '[rust-kernel] boot ok (framekernel, safe core)',
                                 *PROTECTED[1:]], valid=True)

    def test_missing_duplicate_or_spoofed(self):
        for mode, rows in [('protected', PROTECTED), ('refused', REFUSED)]:
            for i, row in enumerate(rows):
                for replacement in ([], [row, row], ['guest: ' + row], [row + ' FAILED']):
                    with self.subTest(mode=mode, i=i, replacement=replacement):
                        self.check(mode, rows[:i] + replacement + rows[i+1:])

    def test_recovery_is_not_protected_service_evidence(self):
        rows = ['[rust-kernel] tenant memory quota: None', *PROTECTED[2:5],
                '[rust-kernel] acceptance entering /bin/snap_xboot heap=65K']
        self.check('xboot', rows, valid=True)
        self.check('protected', rows)
        self.check('xboot', PROTECTED)
        self.check('xboot', rows[:2] + [rows[2].replace('fed90000', 'fed91000')] + rows[3:])
        for i in range(len(rows)):
            self.check('xboot', rows[:i] + rows[i+1:])

    def test_adjacent_swaps(self):
        for i in range(len(PROTECTED) - 1):
            with self.subTest(i=i):
                rows = PROTECTED.copy()
                rows[i], rows[i+1] = rows[i+1], rows[i]
                self.check('protected', rows)

    def test_conflicting_modes(self):
        for rows in (REFUSED + PROTECTED, PROTECTED + REFUSED):
            self.check('protected', rows)
        for row in PROTECTED:
            with self.subTest(row=row):
                self.check('refused', REFUSED + [row])
                self.check('refused', [row] + REFUSED)

    def test_incorrect_or_conflicting_evidence(self):
        for i, old, new in [
            (0, '131072', '65536'),
            (1, '131072', '65536'),
            (2, 'compat format blocked', 'compat format allowed'),
            (3, 'unit 0', 'unit 1'),
            (3, '0xfed90000', '0xfed91000'),
            (4, '1 fault', '0 fault'),
            (5, 'snap_host_worker', 'snap_host_worker_fake'),
        ]:
            bad = PROTECTED[i].replace(old, new)
            with self.subTest(bad=bad):
                self.check('protected', PROTECTED[:i] + [bad] + PROTECTED[i+1:])
                self.check('protected', PROTECTED[:i] + [bad] + PROTECTED[i:])


if __name__ == '__main__':
    unittest.main()
