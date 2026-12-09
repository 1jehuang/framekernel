#!/usr/bin/env python3
"""Offline CLI tests for the NVMe command-timeout host media receipt."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).with_name('check-nvme-timeout-media.py')


class MediaReceipt(unittest.TestCase):
    def setUp(self):
        self.disk = bytearray(9 * 512)
        self.disk[:512] = bytes(1 + i % 255 for i in range(512))
        self.disk[6 * 512:] = (b'\x39' * 512 +
                               bytes(((i * 37 + 11) & 255) ^ 255 for i in range(512)) +
                               b'\x72' * 512)

    def run_checker(self, disk):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'disk.img'
            image.write_bytes(disk)
            return subprocess.run([sys.executable, CHECKER, image], text=True, capture_output=True)

    def test_success(self):
        result = self.run_checker(self.disk)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'NVMe post-reset host readback: sector 7 updated; sectors 6 and 8 preserved\n'
                         'NVMe refused write host readback: all 512 seeded bytes at sector 0 preserved\n')

    def test_damage_and_short_reads(self):
        for lba in (0, 6, 7, 8):
            last = (lba + 1) * 512 - 1
            damaged = self.disk.copy()
            damaged[last] ^= 1
            for kind, image in [('damage', damaged), ('truncation', self.disk[:last])]:
                with self.subTest(lba=lba, kind=kind):
                    result = self.run_checker(image)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, '')
                    expected = ('refused NVMe write changed LBA 0' if lba == 0 else
                                f'post-reset host readback mismatch at LBA {lba}')
                    self.assertEqual(result.stderr.strip(), expected)


if __name__ == '__main__':
    unittest.main()
