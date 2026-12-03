#!/usr/bin/env bash
# CRIU (Linux-native) mode of the live-snapshot bench on the --mem64 cloud
# runner, mirroring what snap-bench-instance.sh does on the AL2023 baseline:
# criu 4.x in a privileged archlinux container on the host kernel. Runs from
# the laptop over `cloud-qemu.sh --mem64 ssh` (cloud-qemu jobs run in an
# unprivileged container where criu lacks CAP_SYS_ADMIN). Ships the working
# tree's snap_bench.c + snap-bench-host.py.
# usage: scripts/snap-criu-job.sh [SIZE_MB] [SAMPLES]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
S="${1:-100}" N="${2:-5}"
T=$(tar -C "$ROOT" -cz crates/usertest/snap_bench.c scripts/snap-bench-host.py scripts/snap-table.py scripts/benchstats.py | base64 -w0)
"$ROOT/scripts/cloud-qemu.sh" --mem64 ssh "set -o pipefail; d=\$(mktemp -d); echo $T | base64 -d | tar -xz -C \$d
sudo docker run --rm --privileged -v \$d:/src:ro -v /dev/shm:/dev/shm archlinux:latest bash -c \
  'pacman -Sy --noconfirm -q criu git gcc python >/dev/null 2>&1 && gcc -O2 -static /src/crates/usertest/snap_bench.c -o /sb \
   && mkdir /rfs && SNAP_DIR=/dev/shm python3 /src/scripts/snap-bench-host.py criu /rfs /sb $S 64 $N' 2>&1 | tee \$d/log
SAMPLES=$N python3 \$d/scripts/snap-table.py \$d/log; grep -q 'snap_${S}m_thaw sample=' \$d/log; rc=\$?; rm -rf \$d; exit \$rc"
