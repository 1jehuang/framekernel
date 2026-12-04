#!/usr/bin/env bash
# Live serial streaming + NVMe IRQ fail-fast for aws-metal-boot-test.sh.
#
# Sourced by the harness (functions only), or run standalone to replay a
# recorded serial log through the exact same parser:
#   scripts/aws-serial-watch.sh --replay LOG [ELAPSED_SECS]
# exits 0 (would continue), 3 (fail-fast would abort). ELAPSED_SECS (default
# NVME_FAILFAST_SECS+1) is the simulated time since first serial output, so the
# "marker missing within N min" rule is exercised too.
#
# Why: `get-console-output --latest` on c8a.metal often returns nothing for
# minutes, so the harness only printed "waiting for serial" while the 7415003
# run spent ~43 s per NVMe IRQ read. The watcher merges the --latest window with
# the full (non-latest) buffer, prints every new line as it appears, and with
# NVME_FAILFAST=1 aborts when:
#   - the NVMe A/B line reports irq median > NVME_IRQ_MAX_US (default 10000), or
#   - neither the A/B line nor the nvme irq_live marker appeared within
#     NVME_FAILFAST_SECS (default 600) of the first serial output, or
#   - the irq_live check printed FAILED.

: "${NVME_IRQ_MAX_US:=10000}"
: "${NVME_FAILFAST_SECS:=600}"
: "${NVME_IRQ_LIVE_RE:=NVMe irq_live=true polls=0 irq_cmds=[1-9][0-9]* irq_wakes=[0-9]+ device_irqs=[1-9]}"
SW_SEEN=0          # lines of the accumulated log already echoed
SW_FIRST_TS=""     # epoch of first non-empty serial output
SW_REASON=""

# sw_ingest ALL_LOG TEXT: append TEXT lines not yet in ALL_LOG (dedupe of the
# overlapping --latest / full windows) and echo new ones with a [serial] prefix.
sw_ingest() {
  local all=$1 text=$2
  [[ -z $text || $text == None ]] && return 0
  [[ -n $SW_FIRST_TS ]] || SW_FIRST_TS=$(date +%s)
  touch "$all"
  printf '%s\n' "$text" | tr -d '\r' | awk -v f="$all" '
    BEGIN { while ((getline l < f) > 0) seen[l]=1 }
    NF && !(($0) in seen) { seen[$0]=1; print }' >> "$all"
  local n; n=$(wc -l < "$all")
  if (( n > SW_SEEN )); then
    sed -n "$((SW_SEEN + 1)),${n}p" "$all" | sed 's/^/[serial] /'
    SW_SEEN=$n
  fi
}

# sw_nvme_check ALL_LOG ELAPSED: returns 3 and sets SW_REASON on fail-fast.
sw_nvme_check() {
  local all=$1 elapsed=$2 ab irq
  if grep -aqE 'NVMe irq_live=[^ ]*.*FAILED' "$all"; then
    SW_REASON="nvme irq_live check FAILED: $(grep -aoE 'NVMe irq_live=.*FAILED' "$all" | head -1)"; return 3
  fi
  ab=$(grep -aoE 'NVMe A/B read[^\r]*irq median=[0-9]+us' "$all" | head -1 || true)
  if [[ -n $ab ]]; then
    irq=${ab##*irq median=}; irq=${irq%us}
    if (( irq > NVME_IRQ_MAX_US )); then
      SW_REASON="nvme irq median ${irq}us > ${NVME_IRQ_MAX_US}us: $ab"; return 3
    fi
    return 0
  fi
  grep -aqE "$NVME_IRQ_LIVE_RE" "$all" && return 0
  if (( elapsed >= NVME_FAILFAST_SECS )); then
    SW_REASON="no nvme-irq marker / A/B line within ${NVME_FAILFAST_SECS}s of first serial output"; return 3
  fi
  return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  [[ ${1:-} == --replay && -n ${2:-} ]] || { echo "usage: $0 --replay LOG [ELAPSED_SECS]" >&2; exit 2; }
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  sw_ingest "$tmp" "$(cat "$2")" | grep -aE 'NVMe|\[verdict\]' || true
  rc=0; sw_nvme_check "$tmp" "${3:-$((NVME_FAILFAST_SECS + 1))}" || rc=$?
  if (( rc == 3 )); then echo "[aws-metal] FAIL-FAST (replay): $SW_REASON"; else echo "[aws-metal] fail-fast replay: would continue"; fi
  exit "$rc"
fi
