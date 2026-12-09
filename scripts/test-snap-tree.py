"""Linux regression: a snapshot workload root adopts detached setup helpers."""
import ctypes
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parents[1] / 'crates/usertest/snap_bench.c'


def become_subreaper():
    # The guest workload root, unlike an ordinary host process, adopts orphans.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), 'PR_SET_CHILD_SUBREAPER')


class SnapshotTree(unittest.TestCase):
    def test_git_setup_leaves_only_the_workload_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / 'snap_bench'
            subprocess.run(['cc', '-Wall', '-Werror', '-O2', SOURCE, '-o', binary], check=True)
            env = dict(os.environ, HOME=tmp, XDG_CONFIG_HOME=tmp, GIT_CONFIG_NOSYSTEM='1')
            run = subprocess.run([binary, 'hold', '4', '4', 'test', '/dev/null', Path(tmp) / 'ws'],
                                 env=env, preexec_fn=become_subreaper, capture_output=True,
                                 text=True, timeout=20)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn('ready git=1', run.stdout)
            self.assertIn(' ok=1', run.stdout)


if __name__ == '__main__':
    unittest.main()
