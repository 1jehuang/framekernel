#!/usr/bin/env bash
# Linux differential test: run the same static test programs on rust-kernel and
# on a reference Linux guest (both QEMU/KVM), then diff per-call errno
# (syzkaller -trace), LTP verdicts, exit status/signal and scratch-dir fs state.
# Suite: ltp_conform (LTP subset), syscall_accept, the checked-in syzkaller
# reproducers (fuzz/syzkaller/repro/*.c) and N freshly generated syzkaller
# programs restricted to our syscalls (scripts/syz-gen.sh).
# Cloud runner only:
#   scripts/cloud-qemu.sh --dirty scripts/diff-linux.sh [n-syz-progs] [first-seed]
# Writes $JOB_OUT/{diff.md,rk-serial.log,linux-serial.log,progs/}.
# Exit 0 iff both guests ran the whole suite and rust-kernel did not crash;
# mismatches are reported (table), not fatal, until the table is triaged to 0.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/scripts/syz-common.sh"
N="${1:-100}"; SEED="${2:-1}"
RUN="${DIFF_RUN_DIR:-$ROOT/target/diff-linux}"
rm -rf "$RUN"; mkdir -p "$RUN/suite"
"$ROOT/scripts/syz-gen.sh" "$RUN/gen" "$N" "$SEED"
cp "$RUN/gen/bin/"* "$RUN/suite/" 2>/dev/null || true
syz_add_static_tests "$RUN/suite"
for c in "$ROOT"/fuzz/syzkaller/repro/*.c; do
  [[ -f $c ]] || continue
  gcc -O1 -static -w -o "$RUN/suite/repro_$(basename "$c" .c)" "$c" -lpthread
done
strip "$RUN/suite/"* || true
echo "diff-linux: suite has $(ls "$RUN/suite" | wc -l) programs"
boot_linux "$RUN/suite" "$RUN/linux" "$RUN/linux-serial.log" 10
boot_rk "$RUN/suite" "$RUN/rk" "$RUN/rk-serial.log" 10
python3 "$ROOT/scripts/syz-diff.py" "$RUN/rk-serial.log" "$RUN/linux-serial.log" "$RUN/gen/progs" --md "$RUN/diff.md"
crash=$(syz_rk_crash "$RUN/rk-serial.log")
if [[ -n "${JOB_OUT:-}" ]]; then
  cp "$RUN/diff.md" "$RUN/rk-serial.log" "$RUN/linux-serial.log" "$JOB_OUT/"
  cp -r "$RUN/gen/progs" "$RUN/gen/c" "$RUN/gen/enable-resolved.txt" "$JOB_OUT/" 2>/dev/null || true
fi
ok=0
grep -aq 'SYZ DONE' "$RUN/linux-serial.log" || { echo "diff-linux: Linux guest did not finish" >&2; ok=1; }
grep -aq 'SYZ DONE' "$RUN/rk-serial.log" || { echo "diff-linux: rust-kernel did not finish" >&2; ok=1; }
[[ -z $crash ]] || { echo "diff-linux: rust-kernel CRASH:"; echo "$crash"; ok=1; }
exit $ok
