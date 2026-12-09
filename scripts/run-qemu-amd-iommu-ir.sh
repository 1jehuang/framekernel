#!/usr/bin/env bash
# AMD-Vi interrupt remapping acceptance: amd-iommu with intremap=on (QEMU then
# honours DTE.IV/IntCtl and the IRT). Unused DTEs carry IV=1 and an empty IRT;
# attached devices get a private IRT with IntCtl=remap, and NVMe MSI-X must
# arrive through it (device_irqs>0) while the full suite passes.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
latest="$ROOT/target/qemu-amd-iommu-ir-wrap.log"
mkdir -p "$ROOT/target"
attempts=$(mktemp -d "$ROOT/target/amdvi-ir-attempts.XXXXXXXX")
echo "AMD-Vi per-attempt logs: $attempts"
# UNEXERCISED: every NVMe command finished before a halt, so no MSI was sent
# and the boot proves nothing about the route. Boot again, bounded.
for attempt in 1 2 3; do
  set +e
  LOG="$attempts/$attempt.log"
  AMD_IOMMU_LOG="$attempts/$attempt.serial" AMD_IOMMU_MODE=amdir "$ROOT/scripts/run-qemu-amd-iommu.sh" 2>&1 | tee "$latest" "$LOG"
  statuses=("${PIPESTATUS[@]}")
  set -e
  [[ ${statuses[1]} == 0 ]] || { echo 'FAIL: could not retain guest log' >&2; exit 1; }
  rc=${statuses[0]}
  [[ $rc -eq 0 ]] || { echo "FAIL: attempt $attempt AMD-Vi suite rc=$rc" >&2; exit "$rc"; }
  grep -q 'NVMe irq_live=.* UNEXERCISED' "$LOG" || break
  echo "amd-iommu-ir: NVMe IRQ path unexercised (attempt $attempt), rebooting" >&2
done
[[ $rc -eq 0 ]] || exit "$rc"
grep -qE 'NVMe irq_live=true polls=0 irq_cmds=[1-9][0-9]* irq_wakes=[0-9]+ device_irqs=[1-9]' "$LOG" ||
  { echo "FAIL: no remapped NVMe MSI-X delivered" >&2; exit 1; }
echo "PASS: AMD-Vi interrupt remapping: remapped NVMe MSI-X live"
