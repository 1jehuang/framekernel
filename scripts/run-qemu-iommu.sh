#!/usr/bin/env bash
# Boot the full QEMU suite behind an emulated Intel VT-d IOMMU and require that
# NVMe DMA is translated through a per-device domain and that DMA to a frame
# outside the domain is blocked and recorded as a remapping fault.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-iommu-serial.log"
mkdir -p "$ROOT/target"
set +e
IOMMU=1 "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || { echo "FAIL: kernel boot rc=$rc" >&2; exit 1; }
grep -q 'IOMMU: VT-d unit 0 at .* translating' "$LOG" || { echo "FAIL: VT-d not enabled" >&2; exit 1; }
grep -q 'IOMMU: attached .* to domain' "$LOG" || { echo "FAIL: no device attached to a DMA domain" >&2; exit 1; }
grep -q 'IOMMU ok: VT-d blocked NVMe DMA to unmapped frame' "$LOG" || { echo "FAIL: unmapped DMA not blocked" >&2; exit 1; }
echo "PASS: VT-d DMA remapping confines NVMe to its domain"
