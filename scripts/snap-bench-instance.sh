#!/usr/bin/env bash
# Baseline-instance side of the live-snapshot bench (SNAP_BENCH=1 rootfs only).
# Runs scripts/snap-bench-host.py for every size in /opt/snap/params, from the
# rootfs extracted at RFS. Output lines go to stdout (the serial console).
# usage: snap-bench-instance.sh {fc|gvisor|criu} RFS [snap-bench-host.py options...]
set -uo pipefail
SYS=$1 RFS=$2; shift 2
[ -f "$RFS/opt/snap/params" ] || exit 0
# shellcheck disable=SC1091
. "$RFS/opt/snap/params"
export SNAP_DIR="${SNAP_DIR:-/dev/shm}"
if [ "$SYS" = criu ] && ! command -v criu >/dev/null; then
  dnf install -y -q criu >/dev/null 2>&1 || true
fi
# Same first command everywhere: the guests run the rootfs git.
[ "$SYS" = criu ] && ! command -v git >/dev/null && dnf install -y -q git >/dev/null 2>&1
for mb in $SNAP_SIZES; do
  python3 "$RFS/opt/snap/snap-bench-host.py" "$SYS" "$RFS" "$RFS/opt/snap/snap_bench.static" \
    "$mb" "$SNAP_RSS_MB" "$SNAP_SAMPLES" "$@" 2>&1 || echo "[snap-bench-host] $SYS ${mb}m FAILED"
done
