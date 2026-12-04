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
# usage: scripts/c8a-combined.sh [--dry-run] [REV] [SERIAL_LOG...]   (default: dry run)
#        scripts/c8a-combined.sh --launch REV                     (the ONLY way to spend)
# Any other flag, in any position, exits 2. --launch takes exactly one REV and
# no serial logs; --launch and --dry-run together exit 2.
# The dry run launches nothing: prints the plan and cost estimate and validates
# the marker checks against recorded serial logs (concatenated, so markers from
# separate prior runs can be combined). Exit 0 iff every marker is found.
# Env: AWS_METAL_TYPE (c8a.metal-24xl) SAMPLES (30) EXPECT_APS (95 live; any
# N/N in dry-run) ENA_STALE_MARKER ACCEPT_MAX_WAIT_SECS (5400) SPOT (1)
# SPOT_MAX_PRICE (bid cap USD/h, 1.60) MAX_USD (15: refuse if TTL-capped worst case
# exceeds it) EBS_USD (3) {RK,LINUX,GVISOR,FC}_SAMPLE_SECS TTL_FLOOR_SECS.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
usage() { sed -n '12,22p' "$0" >&2; exit 2; }
LAUNCH=0 DRYFLAG=0 POS=()
for a in "$@"; do
  case "$a" in
    --launch) LAUNCH=1 ;;
    --dry-run) DRYFLAG=1 ;;
    --) ;;
    -*) echo "[combined] unknown flag: $a" >&2; usage ;;
    *) POS+=("$a") ;;
  esac
done
(( LAUNCH && DRYFLAG )) && { echo "[combined] --launch and --dry-run are exclusive" >&2; usage; }
if (( LAUNCH )); then
  (( ${#POS[@]} == 1 )) || { echo "[combined] --launch needs exactly one REV (got ${#POS[@]} args)" >&2; usage; }
  DRY=0
else
  DRY=1
fi
set -- ${POS[@]+"${POS[@]}"}
REV=${1:-}; shift || true
[[ $DRY == 1 ]] && echo "[combined] DRY RUN (default; real launch needs --launch REV)"
[[ -z $REV ]] && REV=$(git -C "$ROOT" rev-parse --short=12 HEAD)
REV=$(git -C "$ROOT" rev-parse --short=12 "$REV^{commit}") || { echo "[combined] unknown rev" >&2; exit 2; }
export AWS_METAL_TYPE="${AWS_METAL_TYPE:-c8a.metal-24xl}" SAMPLES="${SAMPLES:-30}" SPOT="${SPOT:-1}"
REGION="${AWS_REGION:-us-east-1}"
ACCEPT_TTL="${ACCEPT_MAX_WAIT_SECS:-5400}"
ENA_STALE_MARKER="${ENA_STALE_MARKER:-P0.6 ENA stale DMA ok}"
ENA_IRQ_RE="${ENA_IRQ_RE:-ENA irq_live=true nic_1ms_polls=0 device_irqs=[1-9]}"
ENA_ATTACH_MARKER="${ENA_ATTACH_MARKER:-NET: ENA attached to the AF_INET socket stack}"
NVME_IRQ_RE="${NVME_IRQ_RE:-NVMe irq_live=true polls=0 irq_cmds=[1-9][0-9]* irq_wakes=[0-9]+ device_irqs=[1-9]}"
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
  # ENA MSI-X live (chick): device_irqs>0 proves interrupt wakeups fired.
  if grep -aqE "$ENA_IRQ_RE" "$log"; then echo "  ok   ena-irq: $(grep -aoE "$ENA_IRQ_RE" "$log" | head -1)"
  else echo "  MISS ena-irq: $ENA_IRQ_RE"; grep -aoE 'ENA irq_live=(false|true FAILED)[^\r]*' "$log" | head -2 | sed 's/^/       /'; miss=$((miss+1)); fi
  # ENA handed to userspace sockets (chick): fresh queues passed a health GET.
  if grep -aqF "$ENA_ATTACH_MARKER" "$log"; then echo "  ok   ena-attach: $ENA_ATTACH_MARKER"
  else echo "  MISS ena-attach: $ENA_ATTACH_MARKER"; grep -aoE 'ENA attach FAILED[^\r]*' "$log" | head -2 | sed 's/^/       /'; miss=$((miss+1)); fi
  if grep -aqE "$NVME_IRQ_RE" "$log"; then echo "  ok   nvme-irq: $(grep -aoE "$NVME_IRQ_RE" "$log" | head -1)"
  else echo "  MISS nvme-irq: $NVME_IRQ_RE"; grep -aoE 'NVMe (irq_live=[^\r]*FAILED|A/B[^\r]*)' "$log" | head -2 | sed 's/^/       /'; miss=$((miss+1)); fi
  return $miss
}

# TTLs exactly as aws-4way-bench.sh computes them (measured per-sample x SAMPLES x 1.5).
: "${RK_SAMPLE_SECS:=56}" "${LINUX_SAMPLE_SECS:=11}" "${GVISOR_SAMPLE_SECS:=22}" "${FC_SAMPLE_SECS:=22}" "${TTL_FLOOR_SECS:=900}"
export RK_SAMPLE_SECS LINUX_SAMPLE_SECS GVISOR_SAMPLE_SECS FC_SAMPLE_SECS TTL_FLOOR_SECS
# SNAP_BENCH=1 (live-snapshot workload, scripts/snap-bench-host.py) adds
# SNAP_EXTRA_SECS to every instance: 2 sizes x SNAP_SAMPLES checkpoint rounds.
: "${SNAP_BENCH:=0}" "${SNAP_EXTRA_SECS:=750}"
export SNAP_BENCH SNAP_EXTRA_SECS
# FORKRSS_BENCH (default ON here): fork_rss 64/512/2048 MB, n=30, all 4 systems.
: "${FORKRSS_BENCH:=1}" "${FORKRSS_EXTRA_SECS:=300}"
export FORKRSS_BENCH FORKRSS_EXTRA_SECS
ttl() { local t=$(( $1 * SAMPLES * 3 / 2 )); (( t > TTL_FLOOR_SECS )) || t=$TTL_FLOOR_SECS; [[ "$SNAP_BENCH" == 1 ]] && t=$((t + SNAP_EXTRA_SECS)); [[ "$FORKRSS_BENCH" == 1 ]] && t=$((t + FORKRSS_EXTRA_SECS)); echo "$t"; }
G=180  # TTL guard grace per instance
MAX_USD="${MAX_USD:-15}" EBS_USD="${EBS_USD:-3}"
# Worst case is priced at the Spot bid cap, which every launch passes as MaxPrice,
# so no AZ can bill more than this per hour.
NOW=$(aws ec2 describe-spot-price-history --region "$REGION" --instance-types "$AWS_METAL_TYPE" \
  --product-descriptions Linux/UNIX --start-time "$(date -u +%FT%TZ)" \
  --query 'min(SpotPriceHistory[].SpotPrice)' --output text 2>/dev/null) || NOW=
[[ $NOW =~ ^[0-9.]+$ ]] || NOW=unknown
export SPOT_MAX_PRICE="${SPOT_MAX_PRICE:-1.60}"
# SPOT=0: on-demand. No MaxPrice exists, so budget at the published on-demand
# rate (AWS Pricing API, us-east-1 c8a.metal-24xl = $5.17296/h on 2026-12-04);
# ONDEMAND_USD_H overrides. Both 'now' and worst case use it.
if [[ $SPOT != 1 ]]; then
  OD=$(aws pricing get-products --region us-east-1 --service-code AmazonEC2 --filters \
    Type=TERM_MATCH,Field=instanceType,Value="$AWS_METAL_TYPE" Type=TERM_MATCH,Field=operatingSystem,Value=Linux \
    Type=TERM_MATCH,Field=tenancy,Value=Shared Type=TERM_MATCH,Field=preInstalledSw,Value=NA \
    Type=TERM_MATCH,Field=capacitystatus,Value=Used Type=TERM_MATCH,Field=regionCode,Value="$REGION" \
    --query 'PriceList[0]' --output text 2>/dev/null | grep -o '"USD":"[0-9.]*"' | head -1 | grep -o '[0-9.]*[0-9]') || OD=
  ONDEMAND_USD_H="${ONDEMAND_USD_H:-$OD}"
  [[ $ONDEMAND_USD_H =~ ^[0-9.]+$ ]] && [[ $ONDEMAND_USD_H != 0* ]] || { echo "[combined] SPOT=0: cannot read on-demand price; set ONDEMAND_USD_H; refusing" >&2; exit 2; }
  SPOT_MAX_PRICE=$ONDEMAND_USD_H NOW=$ONDEMAND_USD_H  # launchers ignore it unless SPOT=1
fi
# TTL sizing evidence (rehearsal 30ce0b4, SAMPLES=2, summed measured ns): snap
# <=6.6 s and forkrss rt <=17 s per system, i.e. <=~350 s at n=30, so 750+300 s
# extras keep >2.5x margin. FC bench was ~21 s/sample (63 s / 3 incl. warmup),
# above the old 11 s guess, so FC_SAMPLE_SECS=22. Whole 3-system rehearsal
# wall time: 131-205 s.
# Phase-1 NVMe fail-fast (aws-serial-watch.sh): the 7415003 on-demand run sat
# at ~43 s per NVMe IRQ read. Abort + terminate as soon as that is visible.
: "${NVME_FAILFAST:=1}" "${NVME_FAILFAST_BOOT_SECS:=1200}" "${NVME_FAILFAST_SECS:=600}" "${NVME_IRQ_MAX_US:=10000}"
export NVME_FAILFAST NVME_FAILFAST_BOOT_SECS NVME_FAILFAST_SECS NVME_IRQ_MAX_US
plan() {
  local acc=$((ACCEPT_TTL+G)) rk=$(( $(ttl "$RK_SAMPLE_SECS")+G )) li=$(( $(ttl "$LINUX_SAMPLE_SECS")+G ))
  local gv=$(( $(ttl "$GVISOR_SAMPLE_SECS")+G )) fc=$(( $(ttl "$FC_SAMPLE_SECS")+G ))
  echo "[combined] plan rev=$REV type=$AWS_METAL_TYPE region=$REGION spot=$SPOT samples=$SAMPLES snap=$SNAP_BENCH forkrss=$FORKRSS_BENCH spot_now=\$$NOW/h bid_cap=\$$SPOT_MAX_PRICE/h${ONDEMAND_USD_H:+ (on-demand rate)}"
  echo "  0. runner: cloud-qemu --rev $REV build-combined-inputs-job.sh (BIOS_FEATURES=jcode-workload)"
  echo "  1. acceptance: 1x $AWS_METAL_TYPE, TTL ${ACCEPT_TTL}s+${G}s guard; markers:"
  printf '       %s\n' "${JCODE_MARKERS[@]}" "P0.5 AP Ring 3: gate open, N/N APs armed ... N/N APs (N=${EXPECT_APS:-95})" "[verdict] ena=ok" "$ENA_STALE_MARKER" "/$ENA_IRQ_RE/" "$ENA_ATTACH_MARKER" "/$NVME_IRQ_RE/"
  echo "  2. if 1 passed: aws-4way-bench.sh RUNNER_BUILD=1 BENCH_REV=$REV SAMPLES=$SAMPLES, 4x $AWS_METAL_TYPE (parallel up to the quota preflight's wave size)"
  echo "       TTL = per-sample(s) x $SAMPLES x 1.5, floor ${TTL_FLOOR_SECS}s: rk ${RK_SAMPLE_SECS}->$(ttl "$RK_SAMPLE_SECS")s linux ${LINUX_SAMPLE_SECS}->$(ttl "$LINUX_SAMPLE_SECS")s gvisor ${GVISOR_SAMPLE_SECS}->$(ttl "$GVISOR_SAMPLE_SECS")s fc ${FC_SAMPLE_SECS}->$(ttl "$FC_SAMPLE_SECS")s (+${G}s guard each)"
  echo "  3. aws-reap.sh (skips jcode:managed); table: target/4way-*-$REV/table.md"
  FF_BOOT=$NVME_FAILFAST_BOOT_SECS FF_SECS=$NVME_FAILFAST_SECS FF_US=$NVME_IRQ_MAX_US G_SECS=$G python3 - "$NOW" "$SPOT_MAX_PRICE" "$EBS_USD" "$MAX_USD" "$acc" "$rk" "$li" "$gv" "$fc" <<'PY'
import os, sys
now,cap_p,ebs,mx=sys.argv[1],float(sys.argv[2]),float(sys.argv[3]),float(sys.argv[4])
acc,rk,li,gv,fc=(int(x)/3600 for x in sys.argv[5:])
h=acc+rk+li+gv+fc; worst=h*cap_p+ebs
p=float(now) if now!="unknown" else cap_p
exp=0.75+0.5*(rk+li+gv+fc)
print(f"[combined] cost: expected ~{exp:.1f} instance-h = ~${exp*p+ebs/2:.2f} at spot now; "
      f"worst case (all TTLs, bid cap) {h:.2f} instance-h x ${cap_p:.2f} + ${ebs:.0f} EBS = ${worst:.2f}")
print(f"[combined] phase-1 fail stops spend at <= ${acc*cap_p+ebs/2:.2f}")
ff=(int(os.environ["FF_BOOT"])+int(os.environ["FF_SECS"])+int(os.environ["G_SECS"]))/3600
print(f"[combined] phase-1 NVMe fail-fast (no serial in {os.environ['FF_BOOT']}s, or no nvme-irq / irq median >{os.environ['FF_US']}us within {os.environ['FF_SECS']}s of first serial): spend <= {ff:.2f} instance-h = ${ff*cap_p+ebs/2:.2f}")
print(f"[combined] spend guard: worst ${worst:.2f} {'<=' if worst<=mx else '>'} MAX_USD ${mx:.2f}")
sys.exit(0 if worst<=mx else 3)
PY
}

plan || { echo "[combined] REFUSING: worst case over MAX_USD=$MAX_USD (lower TTLs or raise MAX_USD)" >&2; exit 3; }
# Quota preflight, before any EBS upload: the 2026-12-03 launch spent ~50 min
# uploading, then hit MaxSpotInstanceCountExceeded (Spot vCPU quota 32 vs 96).
# Standard-family Spot vCPU quota (L-34B43A08) minus running Spot standard
# vCPUs must fit >= 1 instance; phase 2 runs in waves of what fits (max 4).
quota_preflight() {
  local code=L-34B43A08 vcpu quota used=0 t n v free lf=(Name=instance-lifecycle,Values=spot)
  [[ $SPOT == 1 ]] || { code=L-1216C47A; lf=(); }  # on-demand standard vCPUs
  vcpu=$(aws ec2 describe-instance-types --region "$REGION" --instance-types "$AWS_METAL_TYPE" \
    --query 'InstanceTypes[0].VCpuInfo.DefaultVCpus' --output text 2>/dev/null)
  quota=$(aws service-quotas get-service-quota --region "$REGION" --service-code ec2 --quota-code "$code" \
    --query 'Quota.Value' --output text 2>/dev/null)
  [[ $vcpu =~ ^[0-9]+$ && $quota =~ ^[0-9.]+$ ]] || { echo "[combined] quota preflight: cannot read vCPUs/quota ($vcpu/$quota)"; return 2; }
  quota=${quota%.*}
  while read -r t n; do
    [[ -n $t && $t =~ ^[acdhimrtz] ]] || continue
    v=$(aws ec2 describe-instance-types --region "$REGION" --instance-types "$t" \
      --query 'InstanceTypes[0].VCpuInfo.DefaultVCpus' --output text 2>/dev/null)
    used=$(( used + ${v:-0} * n ))
  done < <(aws ec2 describe-instances --region "$REGION" \
      --filters Name=instance-state-name,Values=pending,running "${lf[@]}" \
      --query 'Reservations[].Instances[].InstanceType' --output text 2>/dev/null | tr '\t' '\n' | sort | uniq -c | awk '{print $2, $1}')
  free=$(( quota - used )); WAVE_SIZE=$(( free / vcpu )); (( WAVE_SIZE > 4 )) && WAVE_SIZE=4
  echo "[combined] quota preflight ($code): quota=${quota} vCPU, in use=${used}, free=${free}; $AWS_METAL_TYPE=${vcpu} vCPU -> fits $(( free / vcpu ))"
  (( WAVE_SIZE >= 1 )) || { echo "[combined] quota preflight: not even 1 instance fits (need ${vcpu}, free ${free})"; return 4; }
  echo "[combined] phase 2 plan: $(( (4 + WAVE_SIZE - 1) / WAVE_SIZE )) wave(s) of <= $WAVE_SIZE (rk first; waves add wall time, not instance-hours)"
  export WAVE_SIZE
}
if [[ "${QUOTA_PREFLIGHT:-1}" == 1 ]]; then
  quota_preflight; qrc=$?
  if (( qrc )); then
    [[ $DRY == 1 ]] && echo "[combined] dry-run: launch would be REFUSED by quota preflight (rc=$qrc)" \
      || { echo "[combined] REFUSING: quota preflight failed (rc=$qrc); nothing uploaded or launched" >&2; exit 4; }
  fi
fi
if [[ $DRY == 1 ]]; then
  for t in aws-metal-boot-test.sh aws-4way-bench.sh aws-baseline-common.sh aws-linux-baseline.sh \
           aws-gvisor-baseline.sh aws-firecracker-baseline.sh aws-reap.sh aws-ttl-guard.sh build-combined-inputs-job.sh; do
    bash -n "$ROOT/scripts/$t" || { echo "[combined] syntax error in $t"; exit 1; }
  done
  echo "[combined] dry-run: launcher scripts parse"
  (( $# )) || { echo "[combined] dry-run: no serial log given, marker check skipped"; exit 0; }
  T=$(mktemp); cat "$@" > "$T"
  echo "[combined] dry-run: markers vs $*"
  check_markers "$T" "${EXPECT_APS:-}"; miss=$?
  ffrc=0; "$ROOT/scripts/aws-serial-watch.sh" --replay "$T" || ffrc=$?; rm -f "$T"
  (( ffrc == 3 )) && echo "[combined] dry-run: phase 1 would FAIL-FAST and terminate (NVME_FAILFAST=$NVME_FAILFAST)"
  echo "[combined] dry-run: $miss marker(s) missing"; exit $(( miss > 0 || ffrc == 3 ))
fi

OUT="$ROOT/target/combined-$(date +%Y%m%d-%H%M%S)-$REV"; mkdir -p "$OUT"
trap '"$ROOT/scripts/aws-reap.sh" >> "$OUT/reap.log" 2>&1 || true' EXIT
# Abort (Ctrl-C / kill) must stop every descendant: killing only this shell
# once orphaned aws-metal-boot-test.sh mid-upload (2026-12-03 incident).
kill_tree() { local c; for c in $(pgrep -P "$1"); do kill_tree "$c"; done; kill -TERM "$1" 2>/dev/null; }
trap 'echo "[combined] aborted: stopping all children" >&2; for c in $(pgrep -P $$); do kill_tree "$c"; done; exit 130' INT TERM HUP
# Long steps run as background jobs + `wait` so the INT/TERM trap fires at once
# (bash defers traps until a foreground child exits).
BIOS_FEATURES=jcode-workload "$ROOT/scripts/cloud-qemu.sh" --rev "$REV" scripts/build-combined-inputs-job.sh \
  > "$OUT/runner.log" 2>&1 & wait $!
J=$(sed -nE 's/.*job ([^ ]+) rc=0.*/\1/p' "$OUT/runner.log" | tail -1)
[[ -n $J ]] || { echo "[combined] runner build failed (see $OUT/runner.log)"; exit 1; }
D="$ROOT/target/cloud-qemu/$J"
zstd -dqf "$D/rust-kernel-bios.img.zst" -o "$D/rust-kernel-bios.img"
zstd -dqf "$D/rustc-rootfs.tar.zst" -o "$D/rustc-rootfs.tar"
echo "[combined] phase 1: acceptance on $AWS_METAL_TYPE"
SUCCESS_PATTERN='Jcode acceptance: exec-worker|FATAL|panicked|\[verdict\].*ena=fail' \
  PREBUILT_IMG="$D/rust-kernel-bios.img" ROOTFS_TAR="$D/rustc-rootfs.tar" BOOT_MODE=hybrid \
  BIOS_FEATURES=jcode-workload MAX_WAIT_SECS="$ACCEPT_TTL" \
  "$ROOT/scripts/aws-metal-boot-test.sh" > "$OUT/accept.log" 2>&1 & wait $!; arc=$?
I=$(sed -nE 's/.*instance launched: (i-[0-9a-f]+).*/\1/p' "$OUT/accept.log" | head -1)
[[ -n $I ]] && cp "/tmp/rk-console-$I.all.log" "$OUT/accept-console.log" 2>/dev/null
if (( arc == 3 )); then
  echo "[combined] phase 1 FAIL-FAST: $(grep -a 'FAIL-FAST' "$OUT/accept.log" | tail -1); reaping now, phase 2 not launched"
  "$ROOT/scripts/aws-reap.sh" >> "$OUT/reap.log" 2>&1 || true
  exit 1
fi
[[ -s $OUT/accept-console.log ]] || { echo "[combined] phase 1: no console (rc=$arc, see $OUT/accept.log)"; exit 1; }
check_markers "$OUT/accept-console.log" "${EXPECT_APS:-95}" | tee "$OUT/markers.txt"; miss=${PIPESTATUS[0]}
(( miss == 0 )) || { echo "[combined] phase 1 FAILED ($miss missing, harness rc=$arc); phase 2 not launched"; exit 1; }
echo "[combined] phase 1 PASS; phase 2: 4-way n=$SAMPLES"
RUNNER_BUILD=1 BENCH_REV="$REV" "$ROOT/scripts/aws-4way-bench.sh" > "$OUT/4way.log" 2>&1 & wait $!; brc=$?
cat "$OUT/4way.log"
echo "[combined] done rev=$REV phase1=PASS 4way_rc=$brc out=$OUT"
exit "$brc"
