#!/usr/bin/env bash
# P0.6 e1000 data-path gate under VT-d: external HTTP through the gated e1000
# rings, plus the stale-buffer probe (granted frame revoked, gate refuses it,
# forced TX descriptor blocked by the IOMMU with a recorded fault).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-net-iommu-serial.log"
mkdir -p "$ROOT/target"
set +e
IOMMU=1 "$ROOT/scripts/run-qemu-net.sh" | tee "$LOG"
status=("${PIPESTATUS[@]}")
set -e
[[ ${status[1]} == 0 ]] || { echo 'FAIL: network gate log not retained' >&2; exit 1; }
rc=${status[0]}
grep -aq 'P0.6 e1000 stale DMA ok' "$LOG" || { echo "FAIL: e1000 stale-buffer probe missing" >&2; exit 1; }
grep -aq 'NET ok: external HTTP GET status="HTTP/1.0 200 OK"' "$LOG" || { echo "FAIL: gated e1000 HTTP" >&2; exit 1; }
[[ $rc -eq 0 ]] || { echo "FAIL: run-qemu-net rc=$rc" >&2; exit 1; }
echo "PASS: e1000 descriptor gate + stale-buffer DMA blocked under VT-d"
