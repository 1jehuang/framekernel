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
status=("${PIPESTATUS[@]}")
set -e
[[ ${status[1]} == 0 ]] || { echo "FAIL: serial log not retained" >&2; exit 1; }
[[ ${status[0]} == 0 ]] || { echo "FAIL: kernel boot rc=${status[0]}" >&2; exit 1; }
grep -q 'IOMMU: VT-d unit 0 at .* translating' "$LOG" || { echo "FAIL: VT-d not enabled" >&2; exit 1; }
grep -q 'IOMMU: attached .* to domain' "$LOG" || { echo "FAIL: no device attached to a DMA domain" >&2; exit 1; }
grep -q 'IOMMU ok: VT-d blocked NVMe DMA to unmapped frame' "$LOG" || { echo "FAIL: unmapped DMA not blocked" >&2; exit 1; }
# DMA ledger must return to baseline (IOMMU tables only) once every NVMe
# controller instance is dropped: each init pins ~262 frames, so a leak shows
# up as hundreds of entries after the repeated NVMe self-tests.
python3 - "$LOG" <<'PY'
import re, sys
with open(sys.argv[1], 'rb') as stream:
    rows = [line.split() for line in stream if line.startswith(b'[verdict] ')]
fields = [field for row in rows for field in row if field.startswith(b'dma_ledger=')]
if len(rows) != 1 or len(fields) != 1:
    sys.exit('FAIL: expected one verdict with one DMA ledger')
m = re.fullmatch(rb'dma_ledger=(0|[1-9][0-9]*)/([1-9][0-9]*)', fields[0])
if not m:
    sys.exit('FAIL: malformed DMA ledger')
used, capacity = map(int, m.groups())
if used > min(capacity, 64):
    sys.exit(f'FAIL: inconsistent or excessive retained grants: {used}/{capacity}')
print(f'DMA ledger within teardown budget: {used}/{capacity}')
PY
echo "PASS: VT-d DMA remapping confines NVMe to its domain"
