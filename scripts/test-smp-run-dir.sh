#!/usr/bin/env bash
# Stub only the expensive guest runner. Execute both production wrappers.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d); trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp"/{target,scripts,isolated}
cp "$here"/run-qemu-{rustc-smp4,smp4-leases}.sh "$tmp/scripts/"
printf '#!/bin/sh\nexit 0\n' > "$tmp/scripts/run-qemu-rustc.sh"
chmod +x "$tmp/scripts/run-qemu-rustc.sh"
cat > "$tmp/markers" <<'LOG'
[rust-kernel] scheduler acceptance: pingpong/hog/futex passed preempts=20 switches=10 ap_ticks=5 overlap=2
[rust-kernel] idle kick: AP futex wake of the halted BSP root status=0 masked_halts=0
[rust-kernel] thread leases: taken=4 fault_merges=0 in_place=0 miss=[] golden status=0
[rust-kernel] thread lease teardown: kill/exit/exec during lease status=0 reclaimed=4
[rust-kernel] cgroup cpu acceptance: cpu.stat billed busy/not idle, cpu.weight, cgroup.procs/threads
LOG
export RUSTC_QEMU_RUN_DIR="$tmp/isolated"
log=qemu-rustc.serial.log
cp "$tmp/markers" "$tmp/target/$log"
: > "$RUSTC_QEMU_RUN_DIR/$log"
if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo 'accepted stale shared log' >&2; exit 1; fi
# Scheduler markers present only in isolated run; lease markers only in stale log.
head -2 "$tmp/markers" > "$RUSTC_QEMU_RUN_DIR/$log"
if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo 'accepted stale lease receipt' >&2; exit 1; fi
: > "$tmp/target/$log"
cp "$tmp/markers" "$RUSTC_QEMU_RUN_DIR/$log"
"$tmp/scripts/run-qemu-smp4-leases.sh"
for bad in 'golden status=1' 'golden status=0extra'; do
  sed "s/golden status=0/$bad/" "$tmp/markers" > "$RUSTC_QEMU_RUN_DIR/$log"
  if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo "accepted $bad" >&2; exit 1; fi
done
cp "$tmp/markers" "$RUSTC_QEMU_RUN_DIR/$log"
grep 'thread leases:' "$tmp/markers" >> "$RUSTC_QEMU_RUN_DIR/$log"
if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo 'accepted duplicate lease result' >&2; exit 1; fi
for bad in 'reclaimed=3' 'reclaimed=0' 'reclaimed=4extra'; do
  sed "s/reclaimed=4/$bad/" "$tmp/markers" > "$RUSTC_QEMU_RUN_DIR/$log"
  if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo "accepted $bad" >&2; exit 1; fi
done
export RUSTC_QEMU_SERIAL_LOG="$tmp/explicit.serial"
for bad in 'status=01 masked_halts=0' 'status=0' 'status=0 masked_halts=0extra'; do
  sed "s/status=0 masked_halts=0/$bad/" "$tmp/markers" > "$RUSTC_QEMU_SERIAL_LOG"
  if "$tmp/scripts/run-qemu-rustc-smp4.sh"; then echo "accepted wake $bad" >&2; exit 1; fi
done
cp "$tmp/markers" "$RUSTC_QEMU_SERIAL_LOG"
sed -n '/idle kick:/s/status=0/status=1/p' "$tmp/markers" >> "$RUSTC_QEMU_SERIAL_LOG"
if "$tmp/scripts/run-qemu-rustc-smp4.sh"; then echo 'accepted conflicting wake receipts' >&2; exit 1; fi
for value in 1 5 2extra; do
  sed "s/overlap=2/overlap=$value/" "$tmp/markers" > "$RUSTC_QEMU_SERIAL_LOG"
  if "$tmp/scripts/run-qemu-rustc-smp4.sh"; then echo "accepted overlap=$value" >&2; exit 1; fi
done
cat "$tmp/markers" "$tmp/markers" > "$RUSTC_QEMU_SERIAL_LOG"
if "$tmp/scripts/run-qemu-rustc-smp4.sh"; then echo 'accepted duplicate boot results' >&2; exit 1; fi
cp "$tmp/markers" "$RUSTC_QEMU_RUN_DIR/$log"
: > "$RUSTC_QEMU_SERIAL_LOG"
if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo 'ignored explicit empty log' >&2; exit 1; fi
head -2 "$tmp/markers" > "$RUSTC_QEMU_SERIAL_LOG"
if "$tmp/scripts/run-qemu-smp4-leases.sh"; then echo 'accepted lease counts outside explicit log' >&2; exit 1; fi
: > "$RUSTC_QEMU_RUN_DIR/$log"
cp "$tmp/markers" "$RUSTC_QEMU_SERIAL_LOG"
"$tmp/scripts/run-qemu-smp4-leases.sh"
