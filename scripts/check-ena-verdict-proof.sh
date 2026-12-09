#!/usr/bin/env bash
# Offline predicate tests only: no emulated or physical device is exercised.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify "${1:-HEAD}^{commit}")
dir=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/ena-verdict-proof.XXXXXXXX")
printf 'revision=%s evidence=%s\n' "$rev" "$dir"
git -C "$root" archive "$rev" | tar -x -C "$dir"
cd "$dir"
# Resolve from the existing cache or fail; a replay must not fetch dependencies.
export CARGO_NET_OFFLINE=true
src=crates/hal/src/ena.rs
cp "$src" original.rs
harness=ena::proofs::prove_ena_stale_probe_verdict
prove() { cargo kani -p hal --lib --output-format terse --harness "$harness" --exact; }
prove >baseline.log 2>&1
grep -Fxq "Checking harness $harness..." baseline.log
grep -Fxq 'VERIFICATION:- SUCCESSFUL' baseline.log
grep -Fxq 'Complete - 1 successfully verified harnesses, 0 failures, 1 total.' baseline.log
for case in admission refusal fault count; do
  python3 - "$case" "$src" <<'PY'
from pathlib import Path
import sys
s = Path('original.rs').read_text()
start = s.index('pub fn stale_probe_verdict(')
end = s.index('\n}', start)
body = s[start:end]
a, b = {'admission': ('if !granted_admitted', 'if false'),
        'refusal': ('if !revoked_refused', 'if false'),
        'fault': ('if faults == 0', 'if false'),
        'count': ('Ok(faults)', 'Ok(1)')}[sys.argv[1]]
assert body.count(a) == 1
Path(sys.argv[2]).write_text(s[:start] + body.replace(a, b) + s[end:])
PY
  if prove >"$case.log" 2>&1; then echo "control survived: $case" >&2; exit 1; fi
  grep -Fxq 'Failed Checks: assertion failed: result == (admitted && refused && faults != 0).then_some(faults)' "$case.log"
  grep -Fxq "Verification failed for - $harness" "$case.log"
  grep -Fxq 'VERIFICATION:- FAILED' "$case.log"
  grep -Fxq 'Complete - 0 successfully verified harnesses, 1 failures, 1 total.' "$case.log"
  printf 'proof rejected control: %s\n' "$case"
done
