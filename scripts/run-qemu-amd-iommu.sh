#!/usr/bin/env bash
# Boot the full QEMU suite behind an emulated AMD-Vi IOMMU (IVRS) and require
# that NVMe DMA is translated through a per-device domain, that DMA to a frame
# outside the domain is blocked and logged in the event log, and that the
# DMA-pin selftest still holds.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="${AMD_IOMMU_LOG:-$ROOT/target/qemu-amd-iommu-serial.log}"
mkdir -p "$ROOT/target"
runner=run-qemu.sh
if [[ $# == 1 && $1 == --bios ]]; then
  runner=run-qemu-bios.sh
  LOG="${AMD_IOMMU_LOG:-$ROOT/target/qemu-bios-amd-iommu-serial.log}"
elif (( $# )); then exit 2; fi
set +e
IOMMU="${AMD_IOMMU_MODE:-amd}" "$ROOT/scripts/$runner" | tee "$LOG"
status=("${PIPESTATUS[@]}")
set -e
[[ ${status[1]} == 0 ]] || { echo "FAIL: serial log not retained" >&2; exit 1; }
[[ ${status[0]} == 0 ]] || { echo "FAIL: kernel boot rc=${status[0]}" >&2; exit 1; }
grep -q 'IOMMU: AMD-Vi unit 0 at .* translating' "$LOG" || { echo "FAIL: AMD-Vi not enabled" >&2; exit 1; }
grep -q 'IOMMU: attached .* to domain .* (AMD-Vi)' "$LOG" || { echo "FAIL: no device attached to an AMD-Vi domain" >&2; exit 1; }
grep -q 'IOMMU ok: AMD-Vi blocked NVMe DMA to unmapped frame' "$LOG" || { echo "FAIL: unmapped DMA not blocked" >&2; exit 1; }
grep -q 'P0 DMA pin' "$LOG" || { echo "FAIL: DMA pin selftest missing" >&2; exit 1; }
python3 - "$LOG" <<'PY'
import pathlib, sys
rows = pathlib.Path(sys.argv[1]).read_bytes().split(b'\n')
expected = b'[rust-kernel] DMA drain: user and device claims refused at counts 2 and 1'
if rows[-1] or [r.removesuffix(b'\r') for r in rows if b'DMA drain:' in r] != [expected]:
    sys.exit('FAIL: missing or ambiguous DMA drain receipt')
PY
if grep -q 'fail-closed\|DMA untranslated' "$LOG"; then echo "FAIL: IOMMU fell back" >&2; exit 1; fi
if [[ "${AMD_IOMMU_MODE:-amd}" == amdir ]]; then
  grep -q 'AMD-Vi unit at .* interrupt remapping on' "$LOG" || { echo "FAIL: AMD-Vi IR DTEs not installed" >&2; exit 1; }
else
  # QEMU lists the IVRS IOAPIC entry (IR capable) under TCG but not under
  # KVM's in-kernel irqchip; either way the unit must say which it is.
  grep -q 'AMD-Vi unit at .* \(interrupt remapping on\|lacks interrupt remapping\)' "$LOG" || { echo "FAIL: AMD-Vi IR state not reported" >&2; exit 1; }
fi
python3 "$ROOT/scripts/check-dma-ledger.py" "$LOG" "$@"
echo "PASS: AMD-Vi DMA remapping confines NVMe to its domain"
