#!/usr/bin/env bash
# Verify only on hosted Kani. Copy tracked sources, including these edits,
# so the verifier never sees a transient mutant in the caller's checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
scratch=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/dispatch-mutants.XXXXXX")
git archive HEAD | tar -x -C "$scratch"
cp crates/hal/src/{percpu,mitigation,switch_fence}.rs "$scratch/crates/hal/src/"
cd "$scratch"
run() { justrust verify --remote -p hal --lib --harness prove_production_sched_no_smt_corun_and_switch_fenced; }
run
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/switch_fence.rs')
s = p.read_text()
a = 'if a.verw {\n        hw.verw();'
assert s.count(a) == 1
p.write_text(s.replace(a, 'if false {\n        hw.verw();'))
PY
if run > no-verw.log 2>&1; then echo 'no_verw SURVIVED'; exit 1; fi
cat no-verw.log
# Refuse to count build errors, solver deaths, or connection failures as kills.
grep -Ei 'assertion.*(GHOST_VERW|policy.verw)|GHOST_VERW.*policy.verw|Failed Checks:.*assertion' no-verw.log >/dev/null
echo 'no_verw KILLED'
