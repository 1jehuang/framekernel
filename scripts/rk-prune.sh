#!/bin/bash
# rk-prune.sh [--dry-run] [JOBS_DIR]: free cloud-runner disk by deleting the
# src/ checkout of finished jobs. out/ (logs) is always kept.
#   finished = JOBS_DIR/<job>/out/rc exists and no rk-job for <job> is running
#   1. delete src/ of finished jobs whose rc is older than IDLE_MIN (default 60)
#   2. while free space < MIN_FREE_GB (default 40), delete src/ of the oldest
#      remaining finished jobs regardless of age
# Run by cloud-qemu.sh before every job. Test: scripts/test-rk-prune.sh.
# RK_PRUNE_FREE_CMD overrides the free-GB probe (tests only).
set -uo pipefail
DRY=0
[[ ${1:-} == --dry-run ]] && { DRY=1; shift; }
JOBS=${1:-/srv/rk/jobs}
IDLE_MIN=${IDLE_MIN:-60}
MIN_FREE_GB=${MIN_FREE_GB:-40}

free_gb() {
  if [[ -n ${RK_PRUNE_FREE_CMD:-} ]]; then eval "$RK_PRUNE_FREE_CMD"; else
    df --output=avail -BG "$JOBS" | tail -1 | tr -dc 0-9; fi
}
prune() {
  echo "rk-prune: $1 ${2#"$JOBS"/}"
  (( DRY )) || rm -rf -- "$2/src"
  PRUNED+=("$2")
}

# Finished jobs with a src/, oldest rc first.
mapfile -t CAND < <(
  for d in "$JOBS"/*/; do
    d=${d%/}
    [[ -f $d/out/rc && -d $d/src ]] || continue
    pgrep -f "rk-job $(basename "$d") " >/dev/null && continue
    printf '%s %s\n' "$(stat -c %Y "$d/out/rc")" "$d"
  done | sort -n | cut -d' ' -f2-)

PRUNED=()
now=$(date +%s)
for d in "${CAND[@]}"; do
  (( now - $(stat -c %Y "$d/out/rc") > IDLE_MIN * 60 )) && prune idle "$d"
done
for d in "${CAND[@]}"; do
  (( $(free_gb) >= MIN_FREE_GB )) && break
  [[ " ${PRUNED[*]} " == *" $d "* ]] && continue
  prune floor "$d"
done
exit 0
