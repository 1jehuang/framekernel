#!/usr/bin/env python3
import hashlib
import io
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

checker = runpy.run_path(str(Path(__file__).with_name('check-worker-artifacts.py')))


class WorkerEvidence(unittest.TestCase):
    def test_duplicate_json_fields_rejected_before_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / 'record.json'
            for text in ('{"schema":1,"schema":2}', '{"artifacts":{"serial":{"bytes":0,"bytes":1}}}'):
                manifest.write_text(text)
                result = subprocess.run([sys.executable, checker['__file__'], '--root', tmp,
                                         '--manifest', str(manifest)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn('INVALID manifest: duplicate field', result.stderr)

    def test_invalid_metadata_precedes_missing_artifact(self):
        for size, digest in [(True, '0'*64), (-1, '0'*64), (1, 'z'*64), (1, None)]:
            record = {'artifacts': {checker['SERIAL']: {'bytes': size, 'sha256': digest}},
                      'serial_markers': ['pass']}
            with self.subTest(size=size, digest=digest), patch.object(Path, 'open', side_effect=AssertionError):
                self.assertEqual(checker['check'](Path('.'), record), 1)

    def test_markers_must_be_in_hashed_bytes(self):
        class ChangedOnRewind(io.BytesIO):
            def seek(self, offset, whence=0):
                self.getbuffer()[:] = b'passed'
                return super().seek(offset, whence)

        data = b'failed'
        manifest = {'artifacts': {checker['SERIAL']: {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}},
                    'serial_markers': ['passed']}
        with patch.object(Path, 'open', return_value=ChangedOnRewind(data)):
            self.assertEqual(checker['check'](Path('.'), manifest), 1)

    def test_same_run_bundle(self):
        revision = 'a' * 40
        manifest = {'schema': 2, 'revision': revision, 'artifacts': {},
                    'serial_markers': ['strict PASS']}
        receipts = b''.join(b'[rust-kernel] scripted acceptance ' + label + b' passed\r\n'
                            for label in (b'46-mount-ns', b'46-orphan-teardown', b'46-proc-fd-display', b'46-proc-task-dirs',
                                          b'46-rooted-handle', b'47-bwrap'))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in checker['RUN_FILES']:
                data = (revision + '\n').encode() if name == 'revision' else b'strict PASS'
                if name == checker['RUN_SERIAL']:
                    data = receipts + data
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
                manifest['artifacts'][name] = {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}
            check = lambda: checker['check'](root, manifest)
            self.assertEqual(check(), 0)
            for name in checker['RUN_FILES']:
                path = root / name
                data = path.read_bytes()
                path.unlink()
                self.assertEqual(check(), 2, name)
                path.write_bytes(bytes(len(data)))
                self.assertEqual(check(), 1, name)
                path.write_bytes(data)
            manifest['revision'] = 'b' * 40
            self.assertEqual(check(), 1)
            manifest['revision'] = revision
            manifest['serial_markers'].append('missing verdict')
            self.assertEqual(check(), 1)
            manifest['serial_markers'].pop()
            # Even matching hashes and a manifest that asks only for a generic
            # verdict cannot turn a diagnostic substring into a sandbox pass.
            name = checker['RUN_SERIAL']
            wrong = (root / name).read_bytes().replace(b'47-bwrap passed', b'47-bwrap passed (expected)')
            (root / name).write_bytes(wrong)
            manifest['artifacts'][name] = {'bytes': len(wrong), 'sha256': hashlib.sha256(wrong).hexdigest()}
            self.assertEqual(check(), 1)
            del manifest['artifacts']['revision']
            self.assertEqual(check(), 1)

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
