#!/usr/bin/env bash
# THREAD-SMP step 3: thread leases under -smp 4. cgroup_golden's two busy
# threads must overlap on two CPUs (CHECK 28 via --require-parallel), and
# the whole rustc acceptance must stay green with leases on.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RK_LEASES=1 "$ROOT/scripts/run-qemu-rustc-smp4.sh"
LOG="${RUSTC_QEMU_SERIAL_LOG:-${RUSTC_QEMU_RUN_DIR:-$ROOT/target}/qemu-rustc.serial.log}"
line=$(LC_ALL=C awk '/^\[rust-kernel\] thread leases:/ {
    seen++; sub(/\r$/, "")
    if ($0 ~ /^\[rust-kernel\] thread leases: taken=[1-9][0-9]* fault_merges=[0-9]+ in_place=[0-9]+ miss=\[([0-9]+(, [0-9]+)*)?\] golden status=0$/) { valid++; print }
  } END { exit !(seen == 1 && valid == 1) }' "$LOG") ||
  { echo "FAIL: missing, duplicate or invalid thread lease result" >&2; exit 1; }
grep -Fq 'cgroup cpu acceptance:' "$LOG" || { echo "FAIL: cgroup golden" >&2; exit 1; }
# Step 4: kill/exit/exec while a sibling runs leased (reclaim waits).
LC_ALL=C awk '/^\[rust-kernel\] thread lease teardown:/ {
    seen++; sub(/\r$/, "")
    if ($0 ~ /^\[rust-kernel\] thread lease teardown: kill\/exit\/exec during lease status=0 reclaimed=([4-9]|[1-9][0-9]+)$/) valid++
  } END { exit !(seen == 1 && valid == 1) }' "$LOG" ||
  { echo "FAIL: lease teardown" >&2; exit 1; }
echo "PASS: thread leases under -smp 4: $line"
# A startup probe alone cannot establish execution by a live leased thread.
if [[ ,${FEATURES:-}, == *,hal/form-leaf,* ]]; then
  efi="${RUSTC_QEMU_RUN_DIR:-$ROOT/target}/esp/EFI/BOOT/BOOTX64.EFI"
  (
    export PATH="$HOME/.elan/bin:$PATH"
    body=$(mktemp)
    trap 'rm -f "$body"' EXIT
    cd "$ROOT/proofs/lean"
    lake build RkProofs.StackSuffix RkProofs.StackDelayed RkProofs.StackRace RkProofs.TableCoverage >/dev/null
    lake env lean --run EmitHandback.lean "$body"
    cd - >/dev/null
    python3 "$ROOT/scripts/check-form-handback.py" "$body" --efi "$efi" --require-dynamic
  )
  tr -d '\r' < "$LOG" | awk '/^Form handback: SysV probe passed$/ {boot++}
    /^Form handback: live AP verdict matched$/ {if (boot != 1) exit 1; live++}
    END {if (boot != 1 || live != 1) exit 1}' || {
      echo 'FAIL: missing, duplicate or unordered Form lease verdict' >&2; exit 1;
    }
  echo 'PASS: Form matched live AP lease verdict'
fi
