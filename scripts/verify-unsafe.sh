#!/usr/bin/env bash
# Formal harness and unsafe-module inventory gate for rust-kernel.
# Exits non-zero until:
#   1. crates/kernel/src has #![forbid(unsafe_code)] and ZERO `unsafe` tokens.
#   2. Every `unsafe`-containing module in crates/hal/src/ has at least one
#      corresponding `#[kani::proof]` harness registered in crates/hal/src/proofs.rs.
#   3. Every `#[kani::proof]` harness in BOTH `hal` and `kernel` PASSES under `cargo kani`.
# A module tag is an inventory link, NOT evidence that every unsafe operation or
# its safe API contract has been proved. See docs/P0-VERIFICATION.md for scope.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== [1/4] Checking strict framekernel boundary (crates/kernel) ==="
if ! grep -q '#!\[forbid(unsafe_code)\]' crates/kernel/src/lib.rs; then
  echo "FAIL: crates/kernel/src/lib.rs missing #![forbid(unsafe_code)]" >&2
  exit 1
fi
KERNEL_UNSAFE=$(grep -rn '\bunsafe\b' crates/kernel/src/ | grep -v ': *//' || true)
if [[ -n "$KERNEL_UNSAFE" ]]; then
  echo "FAIL: unsafe token found in crates/kernel/src/:" >&2
  echo "$KERNEL_UNSAFE" >&2
  exit 1
fi
echo "OK: crates/kernel has 0 unsafe tokens and #![forbid(unsafe_code)]"

echo "=== [2/4] Auditing every unsafe-containing module in crates/hal/src/ ==="
MISSING=0
TOTAL=0
PROVED=0
for f in crates/hal/src/*.rs; do
  base="$(basename "$f" .rs)"
  [[ "$base" == "proofs" ]] && continue
  if grep -q '\bunsafe\b' "$f"; then
    TOTAL=$((TOTAL + 1))
    # Require explicit `@proves_module:<base>` tag in crates/hal/src/proofs.rs
    if grep -q "@proves_module:${base}\b" crates/hal/src/proofs.rs; then
      PROVED=$((PROVED + 1))
      echo "  [TAGGED] hal::${base} (scope requires review)"
    else
      MISSING=$((MISSING + 1))
      echo "  [MISSING] hal::${base} contains unsafe code but has NO Kani proof tagged @proves_module:${base}" >&2
    fi
  fi
done
echo "Inventory links: ${PROVED}/${TOTAL} unsafe HAL modules have a tagged harness."
if [[ "$MISSING" -gt 0 ]]; then
  echo "FAIL: ${MISSING} unsafe HAL module(s) still lack Kani formal proofs!" >&2
  exit 1
fi

echo "=== [3/4] Running cargo kani on crates/hal ==="
cargo kani -p hal --lib --output-format terse

echo "=== [4/4] Running cargo kani on crates/kernel ==="
cargo kani -p kernel --lib --output-format terse

echo "=== PASS: tagged-module inventory (${PROVED}/${TOTAL}) and all current Kani harnesses passed. ==="
echo "This does NOT certify whole-module soundness, concurrent correctness, P0 isolation or production multi-tenant safety."
echo "Proof scope and remaining obligations: docs/P0-VERIFICATION.md"
