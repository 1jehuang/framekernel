#!/usr/bin/env bash
# Fail-closed IOMMU acceptance: boot plain QEMU (no DMAR/IVRS) with the default
# build (RK_REQUIRE_IOMMU unset => required). The kernel must refuse bus
# mastering for every DMA device instead of falling back to untranslated DMA.
# The opt-out path (RK_REQUIRE_IOMMU=0) is exercised by plain run-qemu.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-iommu-required-serial.log"
mkdir -p "$ROOT/target"
set +e
# IOMMU=0 with RK_REQUIRE_IOMMU=1 overrides run-qemu.sh's dev opt-out default.
IOMMU=0 RK_REQUIRE_IOMMU=1 "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
echo "kernel boot rc=$rc (suite may fail without NVMe; only the gate is checked)"
grep -q 'refusing bus mastering' "$LOG" || { echo "FAIL: no fail-closed refusal logged" >&2; exit 1; }
if grep -q 'DMA untranslated' "$LOG"; then
  echo "FAIL: a device got untranslated DMA without the explicit opt-out" >&2; exit 1
fi
if grep -q 'IOMMU: attached' "$LOG"; then
  echo "FAIL: attach succeeded with no IOMMU present" >&2; exit 1
fi
VERDICT="$(grep -a '\[verdict\]' "$LOG" | tail -1 || true)"
if [[ -n "$VERDICT" ]]; then
  [[ "$VERDICT" == *"nvme_ok=0"* || "$VERDICT" == *"nvme_disabled=1"* ]] ||
    { echo "FAIL: NVMe not disabled: $VERDICT" >&2; exit 1; }
fi
echo "PASS: no-IOMMU host fails closed (no bus mastering, no untranslated DMA)"
