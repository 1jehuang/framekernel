"""Exercise local receipt publication in a private fixture, without any runners."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class Attempts(unittest.TestCase):
    def test_repeated_and_concurrent_runs(self):
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            repo = Path(tmp) / 'fixture'
            scripts = repo / 'scripts'
            scripts.mkdir(parents=True)
            shutil.copy2(Path(__file__).with_name('release-gate.sh'), scripts)
            for name, code in {
                'light-gates.sh': 'echo fixture-light',
                'run-qemu.sh': 'echo fixture-boot',
                'cloud-qemu.sh': 'test "$RK_NO_LAUNCH" = 1 && echo simulated',
            }.items():
                p = scripts / name
                p.write_text('#!/bin/sh\n' + code + '\n')
                p.chmod(0o755)
            (scripts / 'check-proof-wiring.py').write_text('print("fixture")\n')
            for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'fixture']):
                subprocess.run(['git', *args], cwd=repo, check=True)
            rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
            base = repo / 'target/release-gate'
            current = base / (rev[:12] + '.txt')

            def run(skip, expected, temp=tmp):
                result = subprocess.run(['scripts/release-gate.sh'], cwd=repo,
                    env=dict(os.environ, TMPDIR=temp, RELEASE_GATE_SKIP_CLOUD=str(skip)),
                    text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                return current.read_text()

            first = run(0, 0)
            self.assertTrue(first.endswith('verdict GREEN\n'))
            with current.with_suffix('.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertEqual(run(1, 2), first)
            # Interrupt before archive creation: old success must not be current.
            interrupted = run(1, 2, str(repo / 'missing'))
            self.assertNotIn('verdict', interrupted)
            second = run(1, 1)
            self.assertTrue(second.endswith('verdict RED\n'))
            for receipt in (first, interrupted, second):
                attempt = base / receipt.splitlines()[3].split()[1]
                self.assertEqual((attempt / 'receipt.txt').read_text(), receipt)
                if receipt != interrupted:
                    self.assertEqual((attempt / 'run-qemu.log').read_text(), 'fixture-boot\n')


if __name__ == '__main__':
    unittest.main()
