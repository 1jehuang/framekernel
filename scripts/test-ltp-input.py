"""Exercise the actual Linux conformance runner, not just its report parser."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class InputPolicy(unittest.TestCase):
    def test_run_and_refusals(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            exe = root / 'ltp'
            subprocess.run(['gcc', '-O2', '-pthread', repo / 'crates/usertest/ltp_conform.c',
                            '-o', exe], check=True, timeout=60)
            for name, data in [('max', b'#' * 16383), ('large', b'#' * 16384),
                               ('nul', b'#\0ignored')]:
                (root / name).write_bytes(data)
            policy = repo / 'scripts/ltp-expected-failures.txt'
            for path, extra, expected in [(policy, [], 0), (root / 'max', [], 0),
                                          (policy, ['rename_open'], 2), (policy, ['typo'], 2),
                                          *((root / p, [], 2) for p in ('large', 'nul', 'absent', '.'))]:
                with self.subTest(path=path, extra=extra):
                    result = subprocess.run([exe, path, 'rename_open', *extra], capture_output=True,
                                            text=True, env=dict(os.environ, TMPDIR=directory), timeout=20)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    if expected:
                        self.assertEqual(result.stdout, '')
                    else:
                        self.assertIn('LTP summary pass=1 fail=0 xfail=0 xpass=0 total=1', result.stdout)


if __name__ == '__main__':
    unittest.main()
