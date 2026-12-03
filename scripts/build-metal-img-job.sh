#!/usr/bin/env bash
# Cloud-runner job: build the AWS metal boot image (no launch) and return it via
# $JOB_OUT, for scripts/aws-metal-boot-test.sh PREBUILT_IMG=... on the operator.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT/scripts/build-usertests.sh" >/dev/null
BOOT_MODE="${BOOT_MODE:-hybrid}" AWS_METAL_TYPE="${AWS_METAL_TYPE:-c8a.metal-24xl}" DRY_RUN=1 "$ROOT/scripts/aws-metal-boot-test.sh"
case "${BOOT_MODE:-hybrid}" in hybrid|bios) IMG=rust-kernel-bios.img ;; *) IMG=rust-kernel-uefi.img ;; esac
zstd -q -T0 -f "$ROOT/target/$IMG" -o "${JOB_OUT:?}/$IMG.zst"
ls -la "$JOB_OUT"
