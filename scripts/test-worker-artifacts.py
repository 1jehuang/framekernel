#!/usr/bin/env python3
import hashlib
import runpy
import tempfile
import unittest
from pathlib import Path

checker = runpy.run_path(str(Path(__file__).with_name('check-worker-artifacts.py')))


class WorkerEvidence(unittest.TestCase):
    def test_absent_verified_tampered_and_missing_marker(self):
        name = checker['SERIAL']
        data = b'worker pass\n'
        manifest = {'artifacts': {name: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}},
                    'serial_markers': ['worker pass']}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            check = lambda: checker['check'](root, manifest)
            self.assertEqual(check(), 2)
            file = root / name
            file.parent.mkdir()
            file.write_bytes(data)
            self.assertEqual(check(), 0)
            manifest['serial_markers'].append('unseen')
            self.assertEqual(check(), 1)
            manifest['serial_markers'].clear()
            self.assertEqual(check(), 1)
            manifest['serial_markers'].append('worker pass')
            file.write_bytes(data.upper())
            self.assertEqual(check(), 1)
            manifest['artifacts'].clear()
            self.assertEqual(check(), 1)


if __name__ == '__main__':
    unittest.main()
