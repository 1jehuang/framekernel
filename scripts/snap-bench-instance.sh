#!/usr/bin/env bash
# Baseline-instance side of the live-snapshot bench (SNAP_BENCH=1 rootfs only).
# Runs scripts/snap-bench-host.py for every size in /opt/snap/params, from the
# rootfs extracted at RFS. Output lines go to stdout (the serial console).
# usage: snap-bench-instance.sh {fc|gvisor|criu} RFS [snap-bench-host.py options...]
#
# criu: AL2023 does not package criu (and distro 3.x cannot parse 6.x vDSOs),
# so the Linux-native row runs criu 4.x from a privileged archlinux container
# on the same host kernel (checked on the cloud runner, scripts/snap-criu-job.sh).
set -uo pipefail
SYS=$1 RFS=$2; shift 2
[ -f "$RFS/opt/snap/params" ] || exit 0
# shellcheck disable=SC1091
. "$RFS/opt/snap/params"
export SNAP_DIR="${SNAP_DIR:-/dev/shm}"
if [ "$SYS" = criu ]; then
  command -v docker >/dev/null || dnf install -y -q docker >/dev/null 2>&1
  systemctl start docker 2>/dev/null || true
  img=archlinux:latest
  docker pull -q "$img" >/dev/null || { echo "[linux-snap] criu unavailable (docker pull failed): no Linux-native row"; exit 0; }
  for mb in $SNAP_SIZES; do
    docker run --rm --privileged -v "$RFS/opt/snap:/snap:ro" -v /dev/shm:/dev/shm "$img" bash -c \
      "pacman -Sy --noconfirm -q criu git python >/dev/null 2>&1; mkdir -p /rfs;
       SNAP_DIR=/dev/shm python3 /snap/snap-bench-host.py criu /rfs /snap/snap_bench.static $mb $SNAP_RSS_MB $SNAP_SAMPLES" 2>&1 \
      || echo "[snap-bench-host] criu ${mb}m FAILED"
  done
  exit 0
fi
for mb in $SNAP_SIZES; do
  python3 "$RFS/opt/snap/snap-bench-host.py" "$SYS" "$RFS" "$RFS/opt/snap/snap_bench.static" \
    "$mb" "$SNAP_RSS_MB" "$SNAP_SAMPLES" "$@" 2>&1 || echo "[snap-bench-host] $SYS ${mb}m FAILED"
done
