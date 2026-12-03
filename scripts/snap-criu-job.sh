#!/usr/bin/env bash
# Cloud-runner job: CRIU (Linux-native) mode of the live-snapshot bench, so the
# criu path is checked before metal. Jobs run in the runner's Arch container,
# so criu comes from pacman (extra/criu); needs root, hence sudo.
# usage: scripts/cloud-qemu.sh --mem64 scripts/snap-criu-job.sh [SIZE_MB] [SAMPLES]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${JOB_OUT:-$ROOT/target}"; mkdir -p "$OUT"
LOG="$OUT/snap-criu.log"
S="${1:-100}" N="${2:-5}" W="$(mktemp -d)"
command -v criu >/dev/null || sudo pacman -S --noconfirm --needed criu >/dev/null
criu --version | head -1
sudo criu check 2>&1 | tail -3 || true
gcc -O2 -Wall -Werror -static "$ROOT/crates/usertest/snap_bench.c" -o "$W/snap_bench" 2>/dev/null \
  || musl-gcc -O2 -static "$ROOT/crates/usertest/snap_bench.c" -o "$W/snap_bench"
mkdir -p "$W/rfs"
sudo SNAP_DIR=/dev/shm python3 "$ROOT/scripts/snap-bench-host.py" criu "$W/rfs" "$W/snap_bench" "$S" 64 "$N" 2>&1 | tee "$LOG"
SAMPLES="$N" python3 "$ROOT/scripts/snap-table.py" "$LOG"
grep -q "\[linux-snap\] snap_${S}m_thaw sample=" "$LOG"
