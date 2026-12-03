#!/usr/bin/env bash
# Cloud-runner job: CRIU (Linux-native) mode of the live-snapshot bench, so the
# criu path is checked before metal. Installs criu (needs root via sudo).
# usage: scripts/cloud-qemu.sh --mem64 scripts/snap-criu-job.sh [SIZE_MB] [SAMPLES]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
W="$(mktemp -d)"
command -v criu >/dev/null || sudo dnf install -y -q criu || sudo apt-get install -y -q criu
command -v git >/dev/null || sudo dnf install -y -q git
gcc -O2 -Wall -Werror -static "$ROOT/crates/usertest/snap_bench.c" -o "$W/snap_bench" 2>/dev/null \
  || gcc -O2 -Wall -Werror "$ROOT/crates/usertest/snap_bench.c" -o "$W/snap_bench"
mkdir -p "$W/rfs"
LOG="${JOB_OUT:-$W}/snap-criu.log"
sudo SNAP_DIR=/dev/shm python3 "$ROOT/scripts/snap-bench-host.py" criu "$W/rfs" "$W/snap_bench" \
  "${1:-100}" 64 "${2:-5}" 2>&1 | tee "$LOG"
SAMPLES="${2:-5}" python3 "$ROOT/scripts/snap-table.py" "$LOG"
grep -q "\[linux-snap\] snap_${1:-100}m_thaw sample=" "$LOG"
