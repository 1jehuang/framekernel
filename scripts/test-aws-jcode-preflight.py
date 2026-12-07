"""Offline tests: exercise only preflight or invalid modes, never launch AWS."""
import io
import os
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
            with archive.open('r+b') as out:
                out.truncate(archive.stat().st_size - 32768)
            self.assertNotEqual(run('preflight'), 0)
            pack('other/workspace/acceptance.d/60-jcode-worker.run')
            self.assertNotEqual(run('preflight'), 0)


if __name__ == '__main__':
    unittest.main()
