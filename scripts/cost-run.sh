#!/usr/bin/env bash
# Run one workload with HAL cost counters on (kernel feature `cost`) and copy
# its serial log, with one `[cost]` line per op per workload, to $JOB_OUT.
# Runs on the cloud runner, never the laptop:
#   scripts/cloud-qemu.sh --rev REV scripts/cost-run.sh git [--icount]
# Workloads:
#   rustc  run-qemu-rustc.sh: rustc gate + cargo build/test/vendor/proc-macro
#          fixtures + the scripted acceptance.d set
#   git    run-qemu-net-git.sh: the rustc set above plus a real git clone over
#          TLS through AF_INET (one boot covers rustc, cargo test and git)
#   ltp    run-qemu-ltp.sh: the LTP-style static conformance suite only
#   jcode  jcode-acceptance.sh: build Jcode in the guest + exec-worker flow
#          (hours; needs the staged inputs on the runner)
# --icount: QEMU TCG with `-icount shift=0`: the guest TSC advances one tick
# per retired instruction, so `ticks=` in [cost] lines are deterministic
# instruction counts (scripts/cost-budget.sh). Default is KVM.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
w="${1:?usage: cost-run.sh rustc|git|ltp|jcode [--icount]}"
export RK_COST=1
if [[ "${2:-}" == "--icount" ]]; then
  export RK_ACCEL="-accel tcg,tb-size=512 -icount shift=0,sleep=off -cpu max"
  # TCG is ~10-30x slower than KVM.
  export QEMU_TIMEOUT_SECONDS="${QEMU_TIMEOUT_SECONDS:-5400}"
  export LTP_SMP=1 RUSTC_SMP=1
fi
case "$w" in
  rustc) "$ROOT/scripts/run-qemu-rustc.sh"; rc=$? ;;
  git) "$ROOT/scripts/run-qemu-net-git.sh"; rc=$? ;;
  ltp) "$ROOT/scripts/run-qemu-ltp.sh"; rc=$? ;;
  jcode) "$ROOT/scripts/jcode-acceptance.sh"; rc=$? ;;
  *) echo "unknown workload $w" >&2; exit 2 ;;
esac
if [[ -n "${JOB_OUT:-}" ]]; then
  for f in "$ROOT"/target/qemu-rustc.serial.log "$ROOT"/target/ltp-qemu/serial.log; do
    [[ -f "$f" ]] && cp "$f" "$JOB_OUT/$w-$(basename "$f")"
  done
fi
n=$(cat "$ROOT"/target/qemu-rustc.serial.log "$ROOT"/target/ltp-qemu/serial.log 2>/dev/null | grep -ac '^\[cost\]' || true)
echo "[cost-run] $w rc=$rc cost_lines=$n"
# The counters are the product; a workload failure is reported, not fatal,
# as long as some ops were counted.
[[ "$n" -gt 0 ]] || exit "${rc:-1}"
# Kernel perf rows K-p1..K-p5: per-call op-count contracts (fatal).
logs=()
for f in "$ROOT"/target/qemu-rustc.serial.log "$ROOT"/target/ltp-qemu/serial.log; do
  [[ -f "$f" ]] && logs+=("$f")
done
pc=0
python3 "$ROOT/scripts/perf-op-contract.py" "${logs[@]}" || pc=$?
[[ "$pc" -eq 1 ]] && exit 1
exit 0
