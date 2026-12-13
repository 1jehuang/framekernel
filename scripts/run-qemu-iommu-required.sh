#!/usr/bin/env bash
# Fail-closed IOMMU acceptance: boot plain QEMU (no DMAR/IVRS) with the default
# build (RK_REQUIRE_IOMMU unset => required). The kernel must refuse bus
# mastering for every DMA device instead of falling back to untranslated DMA.
# The opt-out path (RK_REQUIRE_IOMMU=0) is exercised by plain run-qemu.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-iommu-required-serial.log"
mkdir -p "$ROOT/target"
runner=run-qemu.sh
if [[ $# == 1 && $1 == --bios ]]; then
  runner=run-qemu-bios.sh
  LOG="$ROOT/target/qemu-bios-iommu-required-serial.log"
elif (( $# )); then exit 2; fi
set +e
# IOMMU=0 with RK_REQUIRE_IOMMU=1 overrides run-qemu.sh's dev opt-out default.
IOMMU=0 RK_REQUIRE_IOMMU=1 "$ROOT/scripts/$runner" | tee "$LOG"
status=("${PIPESTATUS[@]}")
set -e
[[ ${status[1]} == 0 ]] || { echo 'FAIL: serial log not retained' >&2; exit 1; }
rc=${status[0]}
echo "kernel boot rc=$rc"
if [[ $runner == run-qemu-bios.sh ]]; then
  grep -aFq '[rust-kernel] legacy BIOS boot via Multiboot2 (high half: image at ' "$LOG"
fi
case "$rc" in
  0|35) ;;
  *) echo "FAIL: no completed guest verdict (rc=$rc)" >&2; exit 1 ;;
esac
grep -aFq 'IOMMU: no DMAR/IVRS on this host (fail-closed; opt out only with RK_REQUIRE_IOMMU=0); refusing bus mastering' "$LOG" || { echo "FAIL: missing no-remapper refusal" >&2; exit 1; }
if grep -q 'DMA untranslated' "$LOG"; then
  echo "FAIL: a device got untranslated DMA without the explicit opt-out" >&2; exit 1
fi
if grep -q 'IOMMU: attached' "$LOG"; then
  echo "FAIL: attach succeeded with no IOMMU present" >&2; exit 1
fi
VERDICT="$(grep -a '^\[verdict\] ' "$LOG" || true)"
if [[ $rc == 0 && -z "$VERDICT" ]]; then echo 'FAIL: normal exit without device verdict' >&2; exit 1; fi
if [[ $rc == 35 ]]; then
  awk '/^\[rust-kernel\] PANIC:/ { panics++; if (getline && index($0, "IOMMU: no DMAR/IVRS on this host") && index($0, "refusing bus mastering")) matched++ }
       END { exit !(panics == 1 && matched == 1) }' "$LOG" ||
    { echo 'FAIL: guest panic not caused by missing remapper' >&2; exit 1; }
fi
if [[ -n "$VERDICT" ]]; then
  awk '{ for (i=2; i<=NF; ++i) {
           if ($i ~ /^nvme_ok=/) { ok++; if ($i != "nvme_ok=0") bad=1 }
           if ($i ~ /^nvme_disabled=/) { disabled++; if ($i !~ /^nvme_disabled=[1-9][0-9]*$/) bad=1 }
         } } END { exit !(NR == 1 && ok == 1 && disabled == 1 && !bad) }' <<< "${VERDICT%$'\r'}" ||
    { echo "FAIL: NVMe not disabled: $VERDICT" >&2; exit 1; }
fi
echo "PASS: no-IOMMU host fails closed (no bus mastering, no untranslated DMA)"
