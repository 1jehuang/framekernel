#!/usr/bin/env python3
"""Offline CLI tests for run-modelcheck-binaries.py."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


RUNNER = Path(__file__).resolve().with_name("run-modelcheck-binaries.py")


class ModelcheckRunnerTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        tests = self.root / "crates/modelcheck/tests"
        tests.mkdir(parents=True)
        (tests / "example.rs").touch()
        self.deps = self.root / "target/release/deps"
        self.deps.mkdir(parents=True)
        self.modelcheck = self.fixture("modelcheck")
        self.example = self.fixture("example")

    def fixture(self, name, digest="0123456789abcdef", *, fail=False):
        path = self.deps / f"{name}-{digest}"
        result = "FAILED. 0 passed; 1 failed" if fail else "ok. 1 passed; 0 failed"
        path.write_text(f"""#!/bin/sh
set -eu
[ "$#" -eq 1 ] && [ "$1" = --test-threads=1 ] || exit 64
printf '%s %s\\n' '{name}' "$MODELCHECK_ITERS" >> calls
echo 'test result: {result}; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s'
exit {101 if fail else 0}
""")
        path.chmod(0o755)
        return path

    def run_log(self, *paths, error=None, budget="137"):
        log = self.root / "build.log"
        log.write_text("".join(f"justrust test executable: {path}\n" for path in paths))
        proc = subprocess.run(
            [sys.executable, str(RUNNER), str(log)],
            cwd=self.root,
            env={**os.environ, "MODELCHECK_ITERS": budget},
            capture_output=True,
            text=True,
            timeout=10,
        )
        if error is None:
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        else:
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertIn(error, proc.stderr)

    def test_runs_each_binary_once_with_iteration_budget(self):
        self.run_log(self.modelcheck, self.example)
        calls = (self.root / "calls").read_text().splitlines()
        self.assertCountEqual(calls, ["modelcheck 137", "example 137"])

    def test_missing_log_entry(self):
        for only in (self.modelcheck, self.example):
            with self.subTest(only=only):
                self.run_log(only, error="missing modelcheck binaries")

    def test_missing_executable(self):
        self.example.unlink()
        self.run_log(self.modelcheck, self.example, error=str(self.example))

    def test_duplicate_binary(self):
        other = self.fixture("example", "fedcba9876543210")
        self.run_log(self.modelcheck, self.example, other, error=str(other))

    def test_unexpected_name(self):
        unexpected = self.fixture("unexpected")
        self.run_log(self.modelcheck, self.example, unexpected, error=str(unexpected))

    def test_failed_test(self):
        self.fixture("example", fail=True)
        self.run_log(self.modelcheck, self.example, error="failed or incomplete: example")
        self.assertIn("example 137", (self.root / "calls").read_text().splitlines())

    def test_symlink_substitution(self):
        self.example.unlink()
        self.example.symlink_to(self.modelcheck)
        self.run_log(self.modelcheck, self.example, error=str(self.example))
        self.assertFalse((self.root / 'calls').exists())

    def test_zero_exit_incomplete_receipts(self):
        original = self.example.read_text()
        for old, new in [('1 passed', '0 passed'), ('0 ignored', '1 ignored'),
                         ('0 filtered', '1 filtered'), ('test result:', 'no result:')]:
            with self.subTest(old=old):
                self.example.write_text(original.replace(old, new))
                self.run_log(self.modelcheck, self.example, error='failed or incomplete: example')

    def test_invalid_budget(self):
        for budget in ('', '0', '-1', 'lots', str(2**64)):
            with self.subTest(budget=budget):
                self.run_log(self.modelcheck, self.example, budget=budget, error='invalid MODELCHECK_ITERS')
        self.assertFalse((self.root / 'calls').exists())


if __name__ == "__main__":
    unittest.main()
