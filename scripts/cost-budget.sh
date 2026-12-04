#!/usr/bin/env bash
# Instruction-count budget gate: deterministic per-op HAL work must stay
# within scripts/cost-budgets.txt.
#
# Run on the cloud runner (never the laptop):
#   scripts/cloud-qemu.sh --rev REV scripts/cost-budget.sh          # gate
#   scripts/cloud-qemu.sh --rev REV scripts/cost-budget.sh --seed   # re-seed
# or against existing serial logs anywhere (pure parsing, no QEMU):
#   scripts/cost-budget.sh [--seed] LOG...
#
# The gate boots the LTP-style conformance suite (static, no ld.so) under
# QEMU TCG with `-icount shift=0` and one vCPU (scripts/cost-run.sh ltp
# --icount): the guest TSC then counts retired instructions, so the `ticks`
# budget is an instruction count, and every HAL counter (CR3 loads, IPIs,
# TLB flushes, zeroed pages, usercopy calls/bytes, faults, PT pages, frames,
# locks, allocations) is an exact event count. A run with `--seed` writes
# the budgets file (current x 1.25 + slack) to $JOB_OUT for review.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUDGETS="$ROOT/scripts/cost-budgets.txt"
mode=check
[[ "${1:-}" == "--seed" ]] && { mode=seed; shift; }
logs=("$@")
if (( ${#logs[@]} == 0 )); then
  if [[ ! -d /srv/rk && -z "${RK_ALLOW_LOCAL:-}" ]]; then
    echo "cost-budget: run QEMU on the cloud runner: scripts/cloud-qemu.sh --rev REV scripts/cost-budget.sh" >&2
    exit 2
  fi
  "$ROOT/scripts/cost-run.sh" ltp --icount || exit $?
  logs=("$ROOT/target/ltp-qemu/serial.log")
fi
if [[ $mode == seed ]]; then
  out="${JOB_OUT:-$ROOT/target}/cost-budgets.txt"
  python3 "$ROOT/scripts/cost-budget.py" seed "$out" "${logs[@]}" || exit 1
  cp "$out" "$BUDGETS"
  echo "cost-budget: review and commit $out as scripts/cost-budgets.txt"
  exit 0
fi
python3 "$ROOT/scripts/cost-budget.py" check "$BUDGETS" "${logs[@]}"
