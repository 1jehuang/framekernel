"""Offline launcher tests. Any successful launch path uses local stubs."""
import io
import os
import shutil
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('aws-jcode-bench.sh').resolve()


class Preflight(unittest.TestCase):
    def test_gate(self):
        with tempfile.TemporaryDirectory(dir=os.environ.get('JCODE_SCRATCH_DIR')) as tmp:
            archive = Path(tmp) / 'rootfs.tar'
            env = dict(os.environ, JCODE_TAR=str(archive))

            def run(*args):
                return subprocess.run([SCRIPT, *args], env=env, capture_output=True).returncode

            def pack(first):
                with tarfile.open(archive, 'w') as out:
                    out.addfile(tarfile.TarInfo(first))
                    for i in range(2048):
                        out.addfile(tarfile.TarInfo(f'workspace/large-listing-after-match/{i}'))
                    tail = tarfile.TarInfo('workspace/trailing-file')
                    tail.size = 65536
                    out.addfile(tail, io.BytesIO(bytes(tail.size)))

            pack('./workspace/acceptance.d/60-jcode-worker.run')
            self.assertEqual(run('preflight'), 0)
            self.assertNotEqual(run('typo'), 0)
            self.assertNotEqual(run('preflight', 'extra'), 0)
            # Copy the launcher beside fake backends. Exercise the actual
            # child environment, not just an informational preflight print.
            scripts = Path(tmp) / 'scripts'
            scripts.mkdir()
            launcher = Path(shutil.copy2(SCRIPT, scripts))
            for backend in ('aws-metal-boot-test.sh', 'aws-linux-baseline.sh'):
                stub = scripts / backend
                stub.write_text('#!/bin/sh\nprintf "%s:%s" "$SAMPLES" "$RK_WORKLOAD_SAMPLES" > "$0.seen"\n')
                stub.chmod(0o700)
            for count in ('0', '1001', '-1', '1.5', '1 2'):
                self.assertNotEqual(subprocess.run([launcher, 'both'], env=dict(env, SAMPLES=count), capture_output=True).returncode, 0)
            self.assertFalse(list(scripts.glob('*.seen')))
            for key, values in [('MAX_WAIT_SECS', ('0', '5401', '010', '1+1')),
                                ('GUARD_GRACE_SECS', ('181', '-1', '00', '1+1'))]:
                for value in values:
                    with self.subTest(key=key, value=value):
                        result = subprocess.run([launcher, 'both'], env={**env, key: value}, capture_output=True)
                        self.assertEqual(result.returncode, 2)
                        self.assertFalse(list(scripts.glob('*.seen')))
            subprocess.run([launcher, 'both'], env=dict(env, SAMPLES='19', RK_WORKLOAD_SAMPLES='3'), check=True)
            self.assertEqual(sorted(p.read_text() for p in scripts.glob('*.seen')), ['19:19', '19:19'])
            with archive.open('r+b') as out:
                out.truncate(archive.stat().st_size - 32768)
            self.assertNotEqual(run('preflight'), 0)
            pack('other/workspace/acceptance.d/60-jcode-worker.run')
            self.assertNotEqual(run('preflight'), 0)


if __name__ == '__main__':
    unittest.main()
