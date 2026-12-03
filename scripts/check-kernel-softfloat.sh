#!/usr/bin/env bash
# Lazy user FP state (crates/hal/src/syscall.rs) leaves the user's x87/SSE/AVX
# registers live across every syscall and trap, which is only sound while the
# kernel itself never executes an FP/SIMD instruction. Fail if the EFI image
# contains any FP/SIMD instruction other than the explicit save/restore ones.
set -euo pipefail
BIN="${1:?usage: check-kernel-softfloat.sh <boot-uefi.efi>}"
bad=$(objdump -d --no-show-raw-insn "$BIN" \
  | grep -P "^\s+[0-9a-f]+:\t" \
  | grep -E '\s(f[a-z0-9]+|[a-z0-9]*(xmm|ymm|zmm)|v[a-z0-9]+|ldmxcsr|stmxcsr|emms)\b|%[xyz]mm|%st' \
  | grep -vE '\s(fxsave64|fxrstor64|xsave64|xsavec64|xrstor64)\b' || true)
if [[ -n "$bad" ]]; then
  echo "softfloat check: FAIL, kernel executes FP/SIMD instructions:" >&2
  echo "$bad" | head -20 >&2
  exit 1
fi
echo "softfloat check: PASS (no kernel FP/SIMD outside xsave/fxsave)"
