#!/usr/bin/env bash
# Cloud-runner job: build every 4-way input (usertests, rustc rootfs tar, and the
# rk BIOS/hybrid image with BIOS_FEATURES, default workload-bench) and return
# them via $JOB_OUT, so aws-4way-bench.sh RUNNER_BUILD=1 needs no local cargo.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Args "snap" / "forkrss": SNAP_BENCH=1 / FORKRSS_BENCH=1 rootfs (live-snapshot
# and RSS-scaled fork workloads; env does not cross cloud-qemu.sh, args do).
for a in "$@"; do
  case "$a" in snap) export SNAP_BENCH=1 ;; forkrss) export FORKRSS_BENCH=1 ;;
    samples=*) export RK_WORKLOAD_SAMPLES="${a#samples=}" ;; # rk per-workload n (kernel build-time)
    snap_samples=*) export SNAP_SAMPLES="${a#snap_samples=}" ;;
    snap_sizes=*) export SNAP_SIZES="${a#snap_sizes=}" ;;
  esac
done
"$ROOT/scripts/build-usertests.sh" >/dev/null
"$ROOT/scripts/build-rustc-rootfs.sh" >/dev/null
BIOS_FEATURES="${BIOS_FEATURES:-workload-bench}" BOOT_MODE="${BOOT_MODE:-hybrid}" \
  AWS_METAL_TYPE="${AWS_METAL_TYPE:-c8a.metal-24xl}" DRY_RUN=1 ROOTFS_TAR="$ROOT/target/rustc-rootfs.tar" \
  "$ROOT/scripts/aws-metal-boot-test.sh"
zstd -q -T0 -f "$ROOT/target/rust-kernel-bios.img" -o "${JOB_OUT:?}/rust-kernel-bios.img.zst"
zstd -q -T0 -f "$ROOT/target/rustc-rootfs.tar" -o "$JOB_OUT/rustc-rootfs.tar.zst"
rustc --edition 2021 --target x86_64-unknown-linux-musl -C opt-level=2 -C strip=symbols \
  -C target-feature=+crt-static -o "$JOB_OUT/rk-bench-runner" "$ROOT/scripts/baseline-runner/main.rs"
ls -la "$JOB_OUT"
