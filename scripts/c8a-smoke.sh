#!/usr/bin/env bash
# Operator-side c8a.metal rk-only smoke: build the image on the cloud runner at
# a clean REV, launch with a bounded TTL, stop early on the verdict, reap.
# Usage: scripts/c8a-smoke.sh REV [LOGTAG]
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REV=$1; TAG=${2:-$REV}
J=$("$ROOT/scripts/cloud-qemu.sh" --rev "$REV" scripts/build-metal-img-job.sh 2>&1 | sed -nE 's/.*job ([^ ]+) rc=0.*/\1/p' | tail -1)
[[ -n $J ]] || { echo "image build failed"; exit 1; }
D="$ROOT/target/cloud-qemu/$J"; zstd -dqf "$D/rust-kernel-bios.img.zst" -o "$D/rust-kernel-bios.img"
SUCCESS_PATTERN="${SUCCESS_PATTERN:-self-tests passed|FATAL|panicked}" PREBUILT_IMG="$D/rust-kernel-bios.img" BOOT_MODE=hybrid AWS_METAL_TYPE=${AWS_METAL_TYPE:-c8a.metal-24xl} MAX_WAIT_SECS=${MAX_WAIT_SECS:-1500} \
  "$ROOT/scripts/aws-metal-boot-test.sh" > "/tmp/c8a-smoke-$TAG.log" 2>&1; rc=$?
"$ROOT/scripts/aws-reap.sh" 2>&1 | tail -3
I=$(sed -nE 's/.*instance launched: (i-[0-9a-f]+).*/\1/p' "/tmp/c8a-smoke-$TAG.log")
echo "rc=$rc instance=$I log=/tmp/c8a-smoke-$TAG.log console=/tmp/rk-console-$I.all.log"
grep -aE '\[ena\]|ENA |\[verdict\]|MMIO console|SMP bring-up|M3i|FATAL|panicked|IOMMU fault' "/tmp/rk-console-$I.all.log" | sort -u | head -30
grep -E 'launch|terminat|\[verdict\]|FAILED|PASS' "/tmp/c8a-smoke-$TAG.log" | head
