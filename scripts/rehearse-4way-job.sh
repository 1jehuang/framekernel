#!/usr/bin/env bash
# Rehearsal part 1 (cloud-runner job, launched by scripts/rehearse-4way.sh):
# build the EXACT metal 4-way inputs (build-4way-inputs-job.sh snap forkrss
# samples=N: rk image with workload-bench and IOMMU required, rootfs tar,
# rk-bench-runner), render each baseline's real EC2 user-data with
# RENDER_USERDATA (no AWS calls), and boot the rk image in QEMU behind an
# emulated VT-d with the rootfs on a second NVMe, like the metal data volume.
# Part 2 (scripts/rehearse-4way-host.sh) runs the rendered user-data on the
# runner host. Numbers are correctness only and must not be published.
# usage: scripts/cloud-qemu.sh --rev REV scripts/rehearse-4way-job.sh [samples=3]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
O="${JOB_OUT:?}"; N=3
# Large files (tar, sparse data images) go to the sibling stage/ dir, which is
# not copied back to the laptop; rehearse-4way-host.sh deletes it when done.
H="$(dirname "$O")/stage"; mkdir -p "$H"
for a in "$@"; do case "$a" in samples=*) N="${a#samples=}" ;; esac; done
"$ROOT/scripts/build-4way-inputs-job.sh" snap forkrss "samples=$N" "snap_samples=$N"
T="$ROOT/target/rustc-rootfs.tar"
echo "[rehearse] inputs: samples=$N tar_sha=$(sha256sum "$T" | cut -c1-16) specs=$(tar -tf "$T" | grep -c 'acceptance.d/.*\.run$')"
# Real user-data of every baseline launcher (the same text EC2 would get).
export ROOTFS_TAR="$T" SAMPLES="$N" RK_BENCH_RUNNER="$O/rk-bench-runner"
# RENDER_USERDATA must be set on every call: without it these launch instances.
RENDER_USERDATA="$H/linux.ud" "$ROOT/scripts/aws-linux-baseline.sh"
RENDER_USERDATA="$H/gvisor.ud" "$ROOT/scripts/aws-gvisor-baseline.sh"
RENDER_USERDATA="$H/fc.ud" "$ROOT/scripts/aws-firecracker-baseline.sh"
for s in linux gvisor fc; do bash -n "$H/$s.ud"; cp "$H/$s.ud" "$O/"; done
cp "$ROOT/scripts/rehearse-4way-host.sh" "$H/"
G=$(( ($(stat -c %s "$T") + 51200) / 1073741824 + 1 )); (( G >= 32 )) || G=32
truncate -s "${G}G" "$H/linux.ud.img"; dd if="$T" of="$H/linux.ud.img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
# rk side: the metal image (IOMMU required) behind VT-d, rootfs on a 2nd NVMe.
R="$ROOT/target/rehearse"; mkdir -p "$R"
truncate -s 64M "$R/bootdisk.img"
truncate -s "${G}G" "$R/rootfs.img"; dd if="$T" of="$R/rootfs.img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
set +e
# rk QEMU: hard wall timeout plus a console-stall kill. A KVM internal error
# ("entry failed, hardware error 0x7") pauses the VM and QEMU never exits; on
# 2026-12-04 that held the runner 48 min. stall-run kills the whole QEMU process
# group after RK_STALL_SECS (default 1800, same as the metal console stall) of
# no console output, whatever state QEMU is in. Test: scripts/test-stall-run.sh.
: > "$O/rk-console.log"
"$ROOT/scripts/stall-run.sh" "${RK_STALL_SECS:-1800}" "$O/rk-console.log" \
timeout "${QEMU_TIMEOUT_SECONDS:-5400}" qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 4 -m "${QEMU_MEM:-16G}" \
  -nographic -serial stdio -monitor none -device intel-iommu,aw-bits=48 \
  -drive file="$ROOT/target/rust-kernel-bios.img",format=raw,if=ide,snapshot=on \
  -drive file="$R/bootdisk.img",format=raw,if=none,id=a -device nvme,serial=bootdisk-sim,drive=a \
  -drive file="$R/rootfs.img",format=raw,if=none,id=b -device nvme,serial=ebs-rootfs,drive=b \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
echo "[rehearse] rk QEMU rc=$?"
set -e
grep -a '^\[verdict\]' "$O/rk-console.log" | tail -1 || echo "[rehearse] rk: NO [verdict] line"
