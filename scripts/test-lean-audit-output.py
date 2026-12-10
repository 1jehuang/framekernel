#!/usr/bin/env python3
"""Exercise the Lean axiom audit checker through its command-line interface."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECKER = Path(__file__).resolve().with_name("check-lean-audit-output.py")
SOURCE = "#print axioms Foo.bar\n#print axioms Foo.baz\n"
BAR = "'Foo.bar' depends on axioms: [propext]"
BAZ = "'Foo.baz' does not depend on any axioms"


class LeanAuditOutputTests(unittest.TestCase):
    def check_output(self, *lines, valid=False):
        self.assertTrue(CHECKER.is_file(), f"Missing checker: {CHECKER}")
        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "Audit.lean"
            output = Path(tmp) / "output.txt"
            audit.write_text(SOURCE, encoding="utf-8")
            output.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(CHECKER), str(audit), str(output)],
                capture_output=True, text=True, timeout=10,
            )
        self.assertEqual(result.returncode == 0, valid,
                         f"exit {result.returncode}\n{result.stdout}{result.stderr}")

    def test_valid(self):
        self.check_output(BAR, BAZ, valid=True)

    def test_missing(self):
        self.check_output(BAR)

    def test_duplicate(self):
        self.check_output(BAR, BAZ, BAR)

    def test_unexpected_theorem(self):
        self.check_output(BAR, BAZ, "'Foo.other' does not depend on any axioms")

    def test_duplicate_axiom(self):
        self.check_output("'Foo.bar' depends on axioms: [propext, propext]", BAZ)

    def test_disallowed_axiom(self):
        self.check_output("'Foo.bar' depends on axioms: [propext, sorryAx]", BAZ)


if __name__ == "__main__":
    unittest.main()
