#!/usr/bin/env bash
# Ranked "waste" table: per-op HAL work over the Linux-ABI minimum, written to
# docs/EFFICIENCY.md (scripts/waste-report.py has the minimum rules and the
# per-kind cycle weights).
#
#   scripts/waste-report.sh                 # run workloads on the cloud runner, then report
#   scripts/waste-report.sh LABEL=LOG ...   # report from existing serial logs
#
# Without logs it runs, on the cloud runner at HEAD (or $REV), with the
# kernel `cost` feature: `git` (rustc gate + cargo build/test fixtures +
# scripted acceptance + git clone over TLS) and `ltp`; WASTE_JCODE=1 adds the
# multi-hour in-guest Jcode build + exec-worker run. Logs land in
# target/cloud-qemu/<job>/ and are passed to waste-report.py.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT="${WASTE_OUT:-docs/EFFICIENCY.md}"
args=("$@")
if (( ${#args[@]} == 0 )); then
  rev=$(git rev-parse "${REV:-HEAD}")
  wls=(git ltp); [[ -n "${WASTE_JCODE:-}" ]] && wls+=(jcode)
  declare -A logf
  for w in "${wls[@]}"; do
    logf[$w]=$(mktemp)
    RK_NO_LAUNCH=1 scripts/cloud-qemu.sh --rev "$rev" scripts/cost-run.sh "$w" > "${logf[$w]}" 2>&1 &
  done
  wait || true
  for w in "${wls[@]}"; do
    job=$(grep -o 'outputs: target/cloud-qemu/[^/]*/' "${logf[$w]}" | tail -n 1 | sed 's/outputs: //')
    tail -n 2 "${logf[$w]}"
    # ltp jobs copy one serial log under two names; take one per job.
    for f in "$job"/*serial*.log; do [[ -f "$f" ]] && { args+=("$w=$f"); break; }; done
  done
fi
(( ${#args[@]} )) || { echo "waste-report: no logs" >&2; exit 1; }
python3 scripts/waste-report.py --title "Kernel efficiency: HAL work over the Linux-ABI minimum ($(git rev-parse --short "${REV:-HEAD}"))" "${args[@]}" > "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "waste-report: wrote $OUT"
