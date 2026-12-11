#!/usr/bin/env python3
"""Fail if any scripts/*mutants*.sh mutates files in place without first
moving onto a scratch copy (scripts/lib/mutant-scratch.sh, git archive, or an
rsync/tar copy outside the repo). A mutant script that rewrites the shared
tree and cp-restores races every other agent working in the checkout.
Usage: check-mutant-scratch.py [--selftest]"""
import re, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
INPLACE = re.compile(r"sed -i|open\([^)]*['\"]w['\"]\)|write_text\(|^\s*cp \S+ \$\w+\s*$|cp \"\$orig\"", re.M)
SCRATCH = re.compile(r"mutant_scratch_enter|git (-C \S+ )?archive|rsync -a .*\"\$\w+/\"|tar -xf? ?- ?-C|\$SCRATCH/ws|cp --parents -t")

def check(text):
    """Return an error string, or None if the script is scratch-safe."""
    m = INPLACE.search(text)
    if not m:
        return None
    s = SCRATCH.search(text)
    if not s:
        return f"in-place write `{m.group(0).strip()}` with no scratch copy"
    if s.start() > m.start():
        return f"in-place write `{m.group(0).strip()}` before entering scratch"
    return None

def selftest():
    bad = 'cd "$(dirname "$0")/.."\nF=a.rs\ncp $F "$orig"\npython3 - <<PY\nopen(p,\'w\')\nPY\n'
    late = 'open(p,"w")\nmutant_scratch_enter\n'
    good = 'source x; mutant_scratch_enter\nopen(p,"w")\n'
    assert check(bad), "unscratched mutator not flagged"
    assert check(late), "write-before-scratch not flagged"
    assert check(good) is None and check("echo hi\n") is None
    print("check-mutant-scratch: selftest ok")

def main():
    if "--selftest" in sys.argv:
        selftest()
    bad = 0
    for p in sorted((ROOT / "scripts").glob("*mutants*.sh")):
        err = check(p.read_text())
        if err:
            print(f"{p.relative_to(ROOT)}: {err} (source scripts/lib/mutant-scratch.sh)")
            bad = 1
    if not bad:
        print("check-mutant-scratch: all mutant scripts run on scratch copies")
    return bad

sys.exit(main())
