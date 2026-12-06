#!/usr/bin/env bash
# Formal harness and unsafe-module inventory gate for rust-kernel.
# Exits non-zero until:
#   1. crates/kernel/src has #![forbid(unsafe_code)] and ZERO `unsafe` tokens.
#   2. Every `unsafe`-containing module in crates/hal/src/ either has a
#      `@proves_module:<module>` tag on a harness that calls production code
#      (anywhere in crates/hal/src) or is listed as UNPROVED in
#      scripts/unsafe-proof-ledger.txt.
#   3. Every `#[kani::proof]` harness in BOTH `hal` and `kernel` PASSES under `justrust verify` (cargo kani,
#      hosted by default; pass JUSTRUST_REMOTE=off or edit for --local).
#   4. The herd7 x86-TSO litmus tests in scripts/litmus match expect.txt.
# A module tag is an inventory link, NOT evidence that every unsafe operation or
# its safe API contract has been proved. See docs/P0-VERIFICATION.md for scope.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== [1/6] Checking strict framekernel boundary (crates/kernel) ==="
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

# Trusted asm blocks (COM1/debug-exit port I/O, boot stack switch, TSC_AUX)
# must match their text contract; mutant self-test included.
python3 scripts/verify-asm-contracts.py --selftest

echo "=== [2/6] Auditing every unsafe-containing module in crates/hal/src/ ==="
MISSING=0
TOTAL=0
PROVED=0
UNPROVED=0
LEDGER=scripts/unsafe-proof-ledger.txt
for f in crates/hal/src/*.rs; do
  base="$(basename "$f" .rs)"
  [[ "$base" == "proofs" || "$base" == *_proofs ]] && continue
  if grep -q '\bunsafe\b' "$f"; then
    TOTAL=$((TOTAL + 1))
    if grep -rqE "@proves_module:${base}\b" crates/hal/src/; then
      PROVED=$((PROVED + 1))
      echo "  [HARNESS]  hal::${base} (some properties proved; not whole-module soundness)"
    elif grep -qE "^${base}:" "$LEDGER"; then
      UNPROVED=$((UNPROVED + 1))
      echo "  [UNPROVED] hal::${base}: $(grep -E "^${base}:" "$LEDGER" | cut -d: -f2-)"
    else
      MISSING=$((MISSING + 1))
      echo "  [MISSING]  hal::${base} has unsafe code, no harness and no ledger entry" >&2
    fi
  fi
done
echo "Unsafe HAL modules: ${PROVED}/${TOTAL} have production harnesses, ${UNPROVED} explicitly unproved."
if [[ "$MISSING" -gt 0 ]]; then
  echo "FAIL: ${MISSING} unsafe HAL module(s) are neither proved nor acknowledged in ${LEDGER}" >&2
  exit 1
fi

# Without justrust (e.g. the cloud-qemu --mem64 rk-kani container) run cargo kani directly.
if command -v justrust >/dev/null 2>&1; then KANI=(justrust verify); else KANI=(cargo kani); fi
echo "=== [3/6] Running Kani (justrust verify: hosted by default, memory-capped jobs) on crates/hal ==="
"${KANI[@]}" -p hal --lib --output-format terse --jobs "${KANI_JOBS:-16}"

echo "=== [4/6] Running Kani (justrust verify: hosted by default, memory-capped jobs) on crates/kernel ==="
# -Z stubbing: snapshot decode step harnesses stub libcore UTF-8 validation.
"${KANI[@]}" -p kernel --lib --output-format terse -Z stubbing --jobs "${KANI_JOBS:-16}"

echo "=== [5/6] x86-TSO litmus tests for the TLB shootdown protocol (herd7) ==="
./scripts/run-litmus.sh

echo "=== [6/6] Entry/exit machine code: translation validation of the built image ==="
if [[ "${RK_SKIP_ENTRY_ASM:-0}" == 1 ]]; then
  echo "SKIPPED (RK_SKIP_ENTRY_ASM=1): run scripts/verify-entry-asm.py --build where the UEFI target and llvm-pdbutil exist" >&2
else
  python3 scripts/verify-entry-asm.py --build
  B=target/verify-entry-asm/x86_64-unknown-uefi/release
  python3 scripts/verify-entry-asm.py --selftest "$B/boot-uefi.efi" "$B/boot_uefi.pdb"
  # The model's x86 semantics vs the host CPU on every stub instruction form + semantics mutants.
  python3 scripts/check-entry-semantics.py --selftest "$B/boot-uefi.efi" "$B/boot_uefi.pdb"
  # Per-CPU identity: every inlined rdtscp guarded by the CPUID flag and clamped; TSC_AUX writes edx=0.
  python3 scripts/verify-percpu-asm.py "$B/boot-uefi.efi"
  python3 scripts/verify-percpu-asm.py --selftest "$B/boot-uefi.efi"
  # lib.rs port I/O (COM1/0xF4 + HAL allowlist, constant DX on every path) and kstack boot stack switch.
  python3 scripts/verify-port-asm.py "$B/boot-uefi.efi"
  python3 scripts/verify-port-asm.py --selftest "$B/boot-uefi.efi"
  # Lean certificate over the actual release BSP switch bytes and PE addresses.
  python3 scripts/verify-uefi-stack-lean.py "$B/boot-uefi.efi"
  python3 scripts/verify-syscall-push-lean.py "$B/boot-uefi.efi" "$B/boot_uefi.pdb"
  # KP-1: .kentry/.kdata spans, stub placement and .kdata allowlist of the built image.
  python3 scripts/check-kpti-image.py --selftest "$B/boot-uefi.efi" "$B/boot_uefi.pdb"
fi

echo "=== PASS: ${PROVED}/${TOTAL} unsafe modules have harnesses (${UNPROVED} unproved) and all current Kani harnesses passed. ==="
echo "This does NOT certify whole-module soundness, concurrent correctness, P0 isolation or production multi-tenant safety."
echo "Proof scope and remaining obligations: docs/P0-VERIFICATION.md"
