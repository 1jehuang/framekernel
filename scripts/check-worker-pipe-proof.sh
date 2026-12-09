#!/usr/bin/env bash
# Require a passing original and a real assertion failure for each stale end.
set -euo pipefail
rev=$(git rev-parse --verify "${1:-HEAD}^{commit}")
dir=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/worker-pipe-proof.XXXXXXXX")
printf 'revision=%s evidence=%s\n' "$rev" "$dir"
git archive "$rev" | tar -x -C "$dir"
cd "$dir"
src=crates/kernel/src/linux_abi/tasks/live_snapshot/pipe_generation.rs
cp "$src" original.rs
prove() { bash scripts/kani-harness.sh kernel prove_worker_pipe_generation_admission; }
prove >baseline.log 2>&1
grep -Fq 'VERIFICATION:- SUCCESSFUL' baseline.log
for end in input output; do
  python3 - "$src" "$end" <<'PY'
from pathlib import Path
import sys
original = Path('original.rs').read_text()
needle = f'(floor..u64::MAX).contains(&{sys.argv[2]})'
if original.count(needle) != 1:
    raise SystemExit('production freshness check changed; review mutation')
Path(sys.argv[1]).write_text(original.replace(needle, needle.replace('floor..', '0..')))
PY
  if prove >"$end.log" 2>&1; then echo "stale $end end survived" >&2; exit 1; fi
  grep -Fq 'Failed Checks: assertion failed: !accepted' "$end.log"
  grep -Fq 'VERIFICATION:- FAILED' "$end.log"
  echo "stale $end end rejected by proof"
done
