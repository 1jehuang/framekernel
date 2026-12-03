#!/usr/bin/env bash
# Cloud-runner job: CRIU (Linux-native) mode of the live-snapshot bench, so the
# criu path is checked before metal. The runner (Ubuntu 24.04, no apt-get, and
# noble dropped criu) runs it in a privileged debian:bookworm container that
# has criu packaged; same snap_bench.c, same snap-bench-host.py.
# usage: scripts/cloud-qemu.sh --mem64 scripts/snap-criu-job.sh [SIZE_MB] [SAMPLES]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${JOB_OUT:-$ROOT/target}"; mkdir -p "$OUT"
LOG="$OUT/snap-criu.log"
S="${1:-100}" N="${2:-5}"
sudo docker run --rm --privileged -v "$ROOT:/src:ro" -v /dev/shm:/dev/shm debian:bookworm bash -c "
  set -e
  apt-get update -qq >/dev/null && apt-get install -y -qq criu git gcc libc6-dev python3 >/dev/null
  criu --version | head -1
  gcc -O2 -Wall -Werror -static /src/crates/usertest/snap_bench.c -o /snap_bench
  mkdir -p /rfs
  SNAP_DIR=/dev/shm python3 /src/scripts/snap-bench-host.py criu /rfs /snap_bench $S 64 $N
" 2>&1 | tee "$LOG"
SAMPLES="$N" python3 "$ROOT/scripts/snap-table.py" "$LOG"
grep -q "\[linux-snap\] snap_${S}m_thaw sample=" "$LOG"
