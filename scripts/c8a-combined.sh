#!/usr/bin/env bash
# Combined c8a.metal run for one committed REV, Spot + TTL guard, two gated phases:
#   1. acceptance: rk image (BIOS_FEATURES=jcode-workload, Jcode stage in the
#      rootfs) on c8a.metal; the serial log must show both Jcode acceptance
#      markers, 'P0.5 AP Ring 3: gate open' with N/N APs armed and N/N ran,
#      [verdict] ... ena=ok, and the P0.6 ENA stale-DMA gate marker.
#   2. only if phase 1 passed: aws-4way-bench.sh at the same REV with
#      SAMPLES=30 (rk vs AL2023 Linux vs gVisor vs Firecracker, one rootfs tar,
#      identical workloads), each on its own c8a.metal Spot instance.
# aws-reap.sh runs at the end regardless (it never touches jcode:managed).
#
# usage: scripts/c8a-combined.sh REV
#        scripts/c8a-combined.sh --dry-run [REV] [SERIAL_LOG...]
# --dry-run launches nothing: prints the plan and cost estimate and validates
# the marker checks against recorded serial logs (concatenated, so markers from
# separate prior runs can be combined). Exit 0 iff every marker is found.
# Env: AWS_METAL_TYPE (c8a.metal-24xl) SAMPLES (30) EXPECT_APS (95 live; any
# N/N in dry-run) ENA_STALE_MARKER ACCEPT_MAX_WAIT_SECS (5400) SPOT (1)
# SPOT_PRICE (USD/h; default: current us-east-1 min, else 1.45).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRY=0; [[ "${1:-}" == --dry-run ]] && { DRY=1; shift; }
REV=${1:-}; shift || true
[[ $DRY == 1 || -n $REV ]] || { sed -n '2,20p' "$0"; exit 2; }
[[ -z $REV ]] && REV=$(git -C "$ROOT" rev-parse --short=12 HEAD)
REV=$(git -C "$ROOT" rev-parse --short=12 "$REV^{commit}") || { echo "[combined] unknown rev" >&2; exit 2; }
export AWS_METAL_TYPE="${AWS_METAL_TYPE:-c8a.metal-24xl}" SAMPLES="${SAMPLES:-30}" SPOT="${SPOT:-1}"
REGION="${AWS_REGION:-us-east-1}"
ACCEPT_TTL="${ACCEPT_MAX_WAIT_SECS:-5400}"
ENA_STALE_MARKER="${ENA_STALE_MARKER:-P0.6 ENA stale DMA ok}"
JCODE_MARKERS=("Jcode acceptance: offline build and version smoke test passed"
               "Jcode acceptance: exec-worker bash/git/rg tool workflow passed")

# check_markers LOG [EXPECT_APS]: prints one line per marker, returns #missing.
check_markers() {
  local log=$1 want=${2:-} miss=0 m line a b r
  for m in "${JCODE_MARKERS[@]}"; do
    if grep -aqF "$m" "$log"; then echo "  ok   jcode: $m"; else echo "  MISS jcode: $m"; miss=$((miss+1)); fi
  done
  line=$(grep -aoE 'P0\.5 AP Ring 3: gate open, [0-9]+/[0-9]+ APs armed, user ELF exited 42 on [0-9]+/[0-9]+ APs' "$log" | tail -1)
  if [[ $line =~ ([0-9]+)/([0-9]+)\ APs\ armed.*on\ ([0-9]+)/([0-9]+)\ APs ]]; then
    a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} r=${BASH_REMATCH[3]}
    if (( b > 0 && a == b && r == b && BASH_REMATCH[4] == b )) && [[ -z $want || $b == "$want" ]]; then
      echo "  ok   ap-ring3: $a/$b armed, $r/$b ran${want:+ (expected $want)}"
    else echo "  MISS ap-ring3: $a/$b armed, $r/$b ran${want:+ (expected $want)}"; miss=$((miss+1)); fi
  else echo "  MISS ap-ring3: no 'P0.5 AP Ring 3: gate open' line"; miss=$((miss+1)); fi
  if grep -aqE '^\[verdict\].* ena=ok( |$)' "$log"; then echo "  ok   ena: [verdict] ena=ok"
  else echo "  MISS ena: [verdict] ena=ok"; miss=$((miss+1)); fi
  if grep -aqF "$ENA_STALE_MARKER" "$log"; then echo "  ok   ena-p0.6: $ENA_STALE_MARKER"
  else echo "  MISS ena-p0.6: $ENA_STALE_MARKER"; miss=$((miss+1)); fi
  return $miss
}

# TTLs exactly as aws-4way-bench.sh scales them.
ttl() { local t=$(( $1 * (SAMPLES + 1) / 8 )); (( t > $1 )) && echo "$t" || echo "$1"; }
G=180  # TTL guard grace per instance
PRICE="${SPOT_PRICE:-}"
if [[ -z $PRICE ]]; then
  PRICE=$(aws ec2 describe-spot-price-history --region "$REGION" --instance-types "$AWS_METAL_TYPE" \
    --product-descriptions Linux/UNIX --start-time "$(date -u +%FT%TZ)" \
    --query 'min(SpotPriceHistory[].SpotPrice)' --output text 2>/dev/null) || PRICE=
  [[ $PRICE =~ ^[0-9.]+$ ]] || PRICE=1.45
fi
plan() {
  local acc=$((ACCEPT_TTL+G)) rk=$(( $(ttl 2400)+G )) li=$(( $(ttl 2400)+G )) gv=$(( $(ttl 4800)+G )) fc=$(( $(ttl 2400)+G ))
  local cap=$(( acc+rk+li+gv+fc ))
  echo "[combined] plan rev=$REV type=$AWS_METAL_TYPE region=$REGION spot=$SPOT samples=$SAMPLES price=\$$PRICE/h"
  echo "  0. runner: cloud-qemu --rev $REV build-combined-inputs-job.sh (BIOS_FEATURES=jcode-workload)"
  echo "  1. acceptance: 1x $AWS_METAL_TYPE, TTL ${ACCEPT_TTL}s+${G}s guard; markers:"
  printf '       %s\n' "${JCODE_MARKERS[@]}" "P0.5 AP Ring 3: gate open, N/N APs armed ... N/N APs (N=${EXPECT_APS:-95})" "[verdict] ena=ok" "$ENA_STALE_MARKER"
  echo "  2. if 1 passed: aws-4way-bench.sh RUNNER_BUILD=1 BENCH_REV=$REV SAMPLES=$SAMPLES, 4x $AWS_METAL_TYPE in parallel"
  echo "       TTL rk=$(ttl 2400)s linux=$(ttl 2400)s gvisor=$(ttl 4800)s fc=$(ttl 2400)s (+${G}s guard each)"
  echo "  3. aws-reap.sh (skips jcode:managed); table: target/4way-*-$REV/table.md"
  python3 - "$PRICE" "$acc" "$rk" "$li" "$gv" "$fc" <<'PY'
import sys
p=float(sys.argv[1]); acc,rk,li,gv,fc=(int(x)/3600 for x in sys.argv[2:])
cap=acc+rk+li+gv+fc
# Expected: phase 1 ~45 min (Jcode from-source build); phase 2 each system ~60% of its TTL
# (n=7 c7i run: linux/fc ~50 min of 40-min-per-8-iterations budget scaled; gvisor runs 2 platforms).
exp=0.75+0.6*(rk+li+gv+fc)
print(f"[combined] cost: expected ~{exp:.1f} instance-h = ~${exp*p:.0f}; TTL-capped worst case {cap:.1f} instance-h = ${cap*p:.0f}"
      f" (spot ${p:.2f}/h; +EBS gp3 16k IOPS + snapshots, < $3)")
print(f"[combined] phase-1 fail stops spend at <= {acc:.1f} instance-h = ${acc*p:.0f}")
PY
}

plan
if [[ $DRY == 1 ]]; then
  for t in aws-metal-boot-test.sh aws-4way-bench.sh aws-baseline-common.sh aws-linux-baseline.sh \
           aws-gvisor-baseline.sh aws-firecracker-baseline.sh aws-reap.sh aws-ttl-guard.sh build-combined-inputs-job.sh; do
    bash -n "$ROOT/scripts/$t" || { echo "[combined] syntax error in $t"; exit 1; }
  done
  echo "[combined] dry-run: launcher scripts parse"
  (( $# )) || { echo "[combined] dry-run: no serial log given, marker check skipped"; exit 0; }
  T=$(mktemp); cat "$@" > "$T"
  echo "[combined] dry-run: markers vs $*"
  check_markers "$T" "${EXPECT_APS:-}"; miss=$?; rm -f "$T"
  echo "[combined] dry-run: $miss marker(s) missing"; exit $(( miss > 0 ))
fi

OUT="$ROOT/target/combined-$(date +%Y%m%d-%H%M%S)-$REV"; mkdir -p "$OUT"
trap '"$ROOT/scripts/aws-reap.sh" >> "$OUT/reap.log" 2>&1 || true' EXIT
J=$(BIOS_FEATURES=jcode-workload "$ROOT/scripts/cloud-qemu.sh" --rev "$REV" scripts/build-combined-inputs-job.sh 2>&1 \
    | tee "$OUT/runner.log" | sed -nE 's/.*job ([^ ]+) rc=0.*/\1/p' | tail -1)
[[ -n $J ]] || { echo "[combined] runner build failed (see $OUT/runner.log)"; exit 1; }
D="$ROOT/target/cloud-qemu/$J"
zstd -dqf "$D/rust-kernel-bios.img.zst" -o "$D/rust-kernel-bios.img"
zstd -dqf "$D/rustc-rootfs.tar.zst" -o "$D/rustc-rootfs.tar"
echo "[combined] phase 1: acceptance on $AWS_METAL_TYPE"
SUCCESS_PATTERN='Jcode acceptance: exec-worker|FATAL|panicked|\[verdict\].*ena=fail' \
  PREBUILT_IMG="$D/rust-kernel-bios.img" ROOTFS_TAR="$D/rustc-rootfs.tar" BOOT_MODE=hybrid \
  BIOS_FEATURES=jcode-workload MAX_WAIT_SECS="$ACCEPT_TTL" \
  "$ROOT/scripts/aws-metal-boot-test.sh" > "$OUT/accept.log" 2>&1; arc=$?
I=$(sed -nE 's/.*instance launched: (i-[0-9a-f]+).*/\1/p' "$OUT/accept.log" | head -1)
[[ -n $I ]] && cp "/tmp/rk-console-$I.all.log" "$OUT/accept-console.log" 2>/dev/null
[[ -s $OUT/accept-console.log ]] || { echo "[combined] phase 1: no console (rc=$arc, see $OUT/accept.log)"; exit 1; }
check_markers "$OUT/accept-console.log" "${EXPECT_APS:-95}" | tee "$OUT/markers.txt"; miss=${PIPESTATUS[0]}
(( miss == 0 )) || { echo "[combined] phase 1 FAILED ($miss missing, harness rc=$arc); phase 2 not launched"; exit 1; }
echo "[combined] phase 1 PASS; phase 2: 4-way n=$SAMPLES"
RUNNER_BUILD=1 BENCH_REV="$REV" "$ROOT/scripts/aws-4way-bench.sh" 2>&1 | tee "$OUT/4way.log"; brc=${PIPESTATUS[0]}
echo "[combined] done rev=$REV phase1=PASS 4way_rc=$brc out=$OUT"
exit "$brc"
