#!/usr/bin/env bash
# qab-getpid: interleaved KVM A/B of raw syscall cost (getpid_bench, acceptance
# 30-getpid) between revs. usage: scripts/qab-getpid.sh N REV...
# Builds + boots each rev once through qbench.sh (full workload gate), then
# boots the built images N-1 more times round-robin (A B A B ...), so host
# drift hits every rev alike. Prints per-boot medians and, per rev, the median
# of boot medians. Prefer: scripts/cloud-qemu.sh scripts/qab-getpid.sh 10 A B
set -u
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${JOB_OUT:-$ROOT/target/qbench}"; mkdir -p "$OUT"
WORK="${QBENCH_WORK:-$ROOT/target/qbench-work}"
SMP="${QBENCH_SMP:-2}" MEM="${QBENCH_MEM:-6144M}"
N="$1"; shift
"$ROOT/scripts/qbench.sh" "$@" || exit 1
tag() { echo "$1" | tr -c 'A-Za-z0-9._\n-' '_'; }
for R in "$@"; do cp "$OUT/qb-$(tag "$R").serial.log" "$OUT/qab-$(tag "$R").1.log"; done
for ((i = 2; i <= N; i++)); do
  for R in "$@"; do
    t=$(tag "$R"); D="$WORK/$t"; RUN="$D/run"; mkdir -p "$RUN"
    cp "$D/target/rust-kernel-bios.img" "$RUN/boot.img"
    rm -f "$RUN/bd.img" "$RUN/rf.img"; truncate -s 64M "$RUN/bd.img"; truncate -s 1G "$RUN/rf.img"
    dd if="$D/target/rustc-rootfs.tar" of="$RUN/rf.img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
    # Console-stall kill (600s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
    : > "$OUT/qab-$t.$i.log"
    "$STALL_RUN" "${QEMU_STALL_SECS:-600}" "$OUT/qab-$t.$i.log" \
    timeout 1500 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp "$SMP" -m "$MEM" -nographic -serial stdio -monitor none \
      -drive file="$RUN/boot.img",format=raw,if=ide,snapshot=on \
      -drive file="$RUN/bd.img",format=raw,if=none,id=a -device nvme,serial=bootdisk-sim,drive=a \
      -drive file="$RUN/rf.img",format=raw,if=none,id=b -device nvme,serial=ebs-rootfs,drive=b \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
    rm -rf "$RUN"
  done
done
fail=0
for R in "$@"; do
  t=$(tag "$R")
  meds=$(cat "$OUT"/qab-"$t".*.log | grep -ao '\[getpid-bench\] summary.* med=[0-9]*' | sed 's/.*med=//' | sort -n | tr '\n' ' ')
  n=$(echo $meds | wc -w)
  (( n == N )) || { echo "== $R: only $n/$N boots produced a getpid summary"; fail=1; }
  echo "getpid_ab rev=$R boots=$n med_of_meds=$(echo $meds | awk '{print $(int((NF+1)/2))}') sorted_meds=[ $meds] cyc/call"
done
exit $fail
