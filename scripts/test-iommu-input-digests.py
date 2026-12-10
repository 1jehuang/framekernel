#!/usr/bin/env python3
"""Exercise the paired before.sha256 checker at its CLI boundary."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHECK = Path(__file__).with_name('check-iommu-input-digests.py')
BOOT = 'a' * 64 + '  esp/EFI/BOOT/BOOTX64.EFI\n'
MEDIA = 'b' * 64 + '  media\n'
VALID = BOOT + MEDIA


class ManifestTest(unittest.TestCase):
    def compare(self, left, right):
        with tempfile.TemporaryDirectory() as tmp:
            paths = [Path(tmp, side, 'before.sha256') for side in ('left', 'right')]
            for path, text in zip(paths, (left, right)):
                path.parent.mkdir()
                path.write_text(text)
            return subprocess.run([sys.executable, CHECK, *paths], capture_output=True, text=True)

    def test_reordered(self):
        result = self.compare(VALID, MEDIA + BOOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Recorded', result.stdout)

    def test_invalid_on_either_side(self):
        for row in (BOOT, MEDIA):
            for manifest, error in (
                (VALID.replace(row, ''), 'missing'),
                (VALID + row, 'duplicate'),
                (VALID.replace(row, 'c' * 64 + row[64:]), 'mismatch'),
                (VALID.replace(row, row[1:]), 'invalid'),
                (VALID.replace(row, 'g' + row[1:]), 'invalid'),
                (VALID + row.replace(row.split()[1], 'other'), 'invalid'),
            ):
                for pair in ((manifest, VALID), (VALID, manifest)):
                    with self.subTest(pair=pair):
                        result = self.compare(*pair)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(error, result.stderr)


if __name__ == '__main__':
    unittest.main()
