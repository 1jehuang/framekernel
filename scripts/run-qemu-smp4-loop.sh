#!/usr/bin/env bash
# SMP4 rustc regression loop: run the compiler acceptance suite (run-qemu-rustc.sh)
# N times under -smp 4 and classify every run:
#   PASS   QEMU exit 0x10 and all acceptance markers
#   RESET  QEMU rc 0 (-no-reboot turns a triple fault / reset into a clean exit)
#   FATAL  printed panic / KPTI fatal (rc 35)
#   FAIL   anything else (timeout, missing marker)
# usage: scripts/run-qemu-smp4-loop.sh N      (exit 0 only if all N PASS)
# HANG_DUMP=1: after HANG_QUIET_SECS (default 45) of serial silence, dump every
# vCPU's registers + symbolized stack over QMP to $OUT/hang-<i>/backtrace.txt
# (scripts/qemu-hang-dump.py) before the run's timeout kills QEMU.
# Per-run serial logs land in $JOB_OUT (cloud runner) or target/smp4-loop/.
set -uo pipefail
N="${1:?usage: $0 N}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT="${JOB_OUT:-$ROOT/target/smp4-loop}"
mkdir -p "$OUT"
export RUSTC_QEMU_RUN_DIR="$ROOT/target/smp4-loop-run"
# The later -smp wins over run-qemu-rustc.sh's -smp 2.
export RUSTC_QEMU_EXTRA="${RUSTC_QEMU_EXTRA:-} -smp 4"
declare -A count=([PASS]=0 [RESET]=0 [FATAL]=0 [FAIL]=0)
for i in $(seq 1 "$N"); do
  log="$OUT/run-$i.log"
  serial="$RUSTC_QEMU_RUN_DIR/qemu-rustc.serial.log"
  extra=$RUSTC_QEMU_EXTRA dumper=
  if [[ ${HANG_DUMP:-0} == 1 ]]; then
    sock="$RUSTC_QEMU_RUN_DIR/qmp.sock"; rm -f "$sock" "$serial"; mkdir -p "$RUSTC_QEMU_RUN_DIR"
    export RUSTC_QEMU_EXTRA="$extra -qmp unix:$sock,server,nowait"
    python3 "$ROOT/scripts/qemu-hang-dump.py" "$sock" "$serial" "$OUT/hang-$i" "${HANG_QUIET_SECS:-45}" \
      "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" 2>> "$OUT/hang-$i.log" &
    dumper=$!
  fi
  "$ROOT/scripts/run-qemu-rustc.sh" > "$log" 2>&1
  rc=$?
  export RUSTC_QEMU_EXTRA=$extra
  [[ -n $dumper ]] && { rm -f "$sock"; wait "$dumper"; }
  if [[ $rc -eq 0 ]] && grep -aq 'Compiler workload acceptance: PASS' "$log"; then v=PASS
  elif grep -aq 'QEMU exited with code: 0 ' "$log"; then v=RESET
  elif grep -aq 'FATAL\|PANIC' "$serial" 2>/dev/null; then v=FATAL
  else v=FAIL; fi
  count[$v]=$((count[$v] + 1))
  [[ $v == PASS ]] || cp "$serial" "$OUT/serial-$i.log" 2>/dev/null
  echo "[smp4-loop] run $i/$N: $v (rc=$rc) $(grep -a 'FATAL\|PANIC' "$serial" 2>/dev/null | head -n1)"
done
echo "[smp4-loop] rev=$(git rev-parse --short HEAD 2>/dev/null || echo ?) N=$N PASS=${count[PASS]} RESET=${count[RESET]} FATAL=${count[FATAL]} FAIL=${count[FAIL]}"
[[ ${count[PASS]} -eq $N ]]
