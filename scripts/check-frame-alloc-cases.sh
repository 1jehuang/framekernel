#!/usr/bin/env bash
# Split the existing bounded Kani history without changing its assertions or allocator.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify "${1:-HEAD}^{commit}")
d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/frame-alloc-cases.XXXXXXXX")
printf 'revision=%s evidence=%s\n' "$rev" "$d"
printf '%s\n' "$rev" > "$d/revision"
git -C "$root" archive "$rev" | tar -xC "$d"
cd "$d"
unset CARGO_TARGET_DIR
src=crates/hal/src/proofs.rs
cp "$src" original.rs
for n in 2 3 4 5 6; do
  python3 - "$src" "$n" <<'PY'
from pathlib import Path
import sys
source = Path('original.rs').read_text()
start = source.index('fn prove_frame_allocator_no_double_alloc_or_overlap()')
end = source.index('\n    }', start)
body = source[start:end]
selector = 'let pages: u64 = kani::any();\n        kani::assume((2..=6).contains(&pages));'
assert body.count(selector) == 1, 'input domain changed: review case split'
Path(sys.argv[1]).write_text(source[:start] + body.replace(selector, f'let pages: u64 = {int(sys.argv[2])};') + source[end:])
PY
  log="pages-$n.log"
  timeout 60 cargo kani -p hal --lib --output-format terse --harness prove_frame_allocator_no_double_alloc_or_overlap >"$log" 2>&1 || { tail -20 "$log"; exit 1; }
  grep -Fxq 'VERIFICATION:- SUCCESSFUL' "$log"
  grep -Fxq 'Complete - 1 successfully verified harnesses, 0 failures, 1 total.' "$log"
  printf 'pages=%s verified\n' "$n"
done
