#!/usr/bin/env bash
# VT-d interrupt remapping acceptance: boot with an emulated intel-iommu that
# advertises IR + queued invalidation. The kernel must enable QI, install an
# all-blocked IRTE table with compatibility-format interrupts blocked, turn IR
# on, keep DMA translation working through QI flushes, deliver NVMe MSI-X
# through a remapped IRTE (device_irqs>0), and still pass.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
latest="$ROOT/target/qemu-iommu-ir-serial.log"
mkdir -p "$ROOT/target"
attempts=$(mktemp -d "$ROOT/target/vtd-ir-attempts.XXXXXXXX")
echo "VT-d per-attempt logs: $attempts"
# A boot whose NVMe commands all completed before any waiter halted sends no
# MSI and proves nothing (marker says UNEXERCISED): boot again, bounded.
for attempt in 1 2 3; do
  set +e
  LOG="$attempts/$attempt.log"
  IOMMU=ir "$ROOT/scripts/run-qemu.sh" | tee "$latest" "$LOG"
  statuses=("${PIPESTATUS[@]}")
  set -e
  [[ ${statuses[1]} == 0 ]] || { echo 'FAIL: could not retain guest log' >&2; exit 1; }
  rc=${statuses[0]}
  [[ $rc -eq 0 ]] || { echo "FAIL: attempt $attempt kernel suite rc=$rc" >&2; exit 1; }
  grep -q 'NVMe irq_live=.* UNEXERCISED' "$LOG" || break
  echo "iommu-ir: NVMe IRQ path unexercised (attempt $attempt), rebooting" >&2
done
grep -q 'interrupt remapping on' "$LOG" || { echo "FAIL: IR not enabled" >&2; exit 1; }
grep -q 'lacks interrupt remapping' "$LOG" && { echo "FAIL: unit reported no IR" >&2; exit 1; }
grep -q 'invalidation queue error' "$LOG" && { echo "FAIL: QI error" >&2; exit 1; }
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
grep -qE 'NVMe irq_live=true polls=0 irq_cmds=[1-9][0-9]* irq_wakes=[0-9]+ device_irqs=[1-9]' "$LOG" ||
  { echo "FAIL: no remapped NVMe MSI-X delivered" >&2; exit 1; }
python3 "$ROOT/scripts/check-dma-ledger.py" "$LOG"
echo "PASS: VT-d interrupt remapping on (deny-by-default IRTEs, compat blocked), remapped NVMe MSI-X live, suite rc=0"
