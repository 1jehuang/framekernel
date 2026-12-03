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
  # Setup is bounded (CRIU_SETUP_SECS, default 300) so it can never eat the
  # instance TTL: docker install + one image pull + one pacman install, then
  # every size runs in the same container. Timed on the console.
  t0=$(date +%s); img=archlinux:latest; lim="${CRIU_SETUP_SECS:-300}"
  skip() { echo "[linux-snap] criu unavailable ($1 after $(( $(date +%s) - t0 ))s): no host-kernel CRIU row"; exit 0; }
  command -v docker >/dev/null || timeout "$lim" dnf install -y -q docker >/dev/null 2>&1 || skip "dnf install docker"
  systemctl start docker 2>/dev/null || true
  timeout $(( lim - ($(date +%s) - t0) )) docker pull -q "$img" >/dev/null || skip "docker pull"
  cid=$(docker run -d --privileged -v "$RFS/opt/snap:/snap:ro" -v /dev/shm:/dev/shm "$img" sleep infinity) || skip "docker run"
  trap 'docker rm -f "$cid" >/dev/null 2>&1' EXIT
  rem=$(( lim - ($(date +%s) - t0) )); (( rem > 0 )) || skip "setup budget"
  timeout "$rem" docker exec "$cid" pacman -Sy --noconfirm -q criu git python >/dev/null 2>&1 || skip "pacman criu"
  echo "[linux-snap] criu setup $(( $(date +%s) - t0 ))s: $(docker exec "$cid" criu --version | head -1)"
  docker exec "$cid" mkdir -p /rfs
  for mb in $SNAP_SIZES; do
    docker exec -e SNAP_DIR=/dev/shm "$cid" python3 /snap/snap-bench-host.py criu /rfs /snap/snap_bench.static \
      "$mb" "$SNAP_RSS_MB" "$SNAP_SAMPLES" 2>&1 || echo "[snap-bench-host] criu ${mb}m FAILED"
  done
  exit 0
fi
for mb in $SNAP_SIZES; do
  python3 "$RFS/opt/snap/snap-bench-host.py" "$SYS" "$RFS" "$RFS/opt/snap/snap_bench.static" \
    "$mb" "$SNAP_RSS_MB" "$SNAP_SAMPLES" "$@" 2>&1 || echo "[snap-bench-host] $SYS ${mb}m FAILED"
done
