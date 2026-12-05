#!/usr/bin/env bash
# One batched AWS .metal calibration run for every hal::cost_profile constant.
#
# For each instance type (default: the four profiled .metal families) this
# boots ONE disposable instance from a single prebuilt image (kernel features
# `cost,workload-bench`, optional rustc rootfs) through aws-metal-boot-test.sh,
# which arms the detached hard-TTL guard (aws-ttl-guard.sh) and always
# terminates the instance and deletes the AMI/snapshot on exit. Types run in
# parallel; a global deadline kills stragglers and aws-reap.sh sweeps anything
# tagged rk:test=framekernel at the end.
#
# What is measured (all from the EC2 serial console log):
#   [cost-profile] OP median_ps=.. min_ps=.. max_ps=..   boot TSC calibration
#        of every boot-measured hal::cost_profile::Op (cr3, invlpg, invpcid,
#        full_flush, ipi_rtt, invlpgb, tlbsync, iotlb_inv, copy_byte, zero_4k)
#        and the ENA completion distrust gate (`ena_cdesc`:
#        ena_slots::{rx_accept,tx_accept} + owned-bit check/clear, 1581afa).
#   [cost] TAG op=.. n=.. ticks=..   per-op exclusive TSC ticks of the
#        workload (feature `cost`): syscall entry/exit (sys39 getpid), fstat
#        fast path (sys5), page fault (fault), context switch (sys24
#        sched_yield), poll wake (sys7 poll) per WORKLOAD_OPS, plus the hot
#        ops cost-profile-check.py validates against the Lean price tables.
#   [rust-kernel] ENA NET ok .. tx_pkts/rx_pkts   ENA traffic for the distrust
#        overhead per packet.
# Output: $OUT/<type>.serial.log, $OUT/<type>.run.log and $OUT/summary.txt
# (per type, per constant: measured median vs current profile value, ready
# to paste into cost_profile.rs with `calibrated: true`).
#
# Launch is refused unless RK_CALIBRATE_LAUNCH=1 (spend guard). --dry-run (or
# DRY_RUN=1) builds the image and prints the plan without touching AWS.
# --summarize DIR re-runs only the summary over an existing output dir.
#
# Env: TYPES ("c7i.metal-24xl c8i.metal-48xl c7a.metal-48xl c8a.metal-24xl"),
#   AWS_REGION, MAX_WAIT_SECS per instance (1500), TOTAL_TTL_SECS hard cap for
#   the whole batch (3600), ROOTFS_TAR (optional rustc rootfs for the
#   workload ops), PREBUILT_IMG (skip the build), SPOT=1, OUT dir.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TYPES="${TYPES:-c7i.metal-24xl c8i.metal-48xl c7a.metal-48xl c8a.metal-24xl}"
REGION="${AWS_REGION:-us-east-1}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-1500}"
TOTAL_TTL_SECS="${TOTAL_TTL_SECS:-3600}"
OUT="${OUT:-$ROOT/target/metal-calibrate-$(date -u +%Y%m%dT%H%M%SZ)}"
DRY=0
[[ "${1:-}" == --dry-run || "${DRY_RUN:-0}" == 1 ]] && DRY=1

summarize() {
  python3 - "$1" "$ROOT" <<'PY'
import os, re, sys
out, root = sys.argv[1], sys.argv[2]
src = open(os.path.join(root, "crates/hal/src/cost_profile.rs")).read()
names = re.search(r"OP_NAMES: \[&str; NOP\] = \[(.*?)\];", src, re.S).group(1)
names = re.findall(r'"(\w+)"', names)
PROF = {"c7i": "C7I", "c8i": "C8I", "c7a": "C7A", "c8a": "C8A"}
def unit(v):
    m = re.match(r"(us|ns|ps)\((\d+)\)", v.strip())
    if not m: return None
    return int(m.group(2)) * {"us": 10**6, "ns": 1000, "ps": 1}[m.group(1)]
# Kernel perf rows: [cost] op -> constant name.
# Kernel perf rows: hal::cost_profile::WORKLOAD_OPS, (op name, [cost] row).
wl = re.search(r"WORKLOAD_OPS: \[\(Op, &str\); \d+\] = \[(.*?)\];", src, re.S).group(1)
CAMEL = {"SyscallRtt": "syscall_rtt", "FstatFast": "fstat_fast", "PageFault": "page_fault",
         "CtxSwitch": "ctx_switch", "PollWake": "poll_wake"}
WORK = {row: CAMEL[op] for op, row in re.findall(r'\(Op::(\w+), "(\w+)"\)', wl)}
assert len(WORK) == 5, WORK
lines = []
for f in sorted(os.listdir(out)):
    if not f.endswith(".serial.log"): continue
    t = f[: -len(".serial.log")]
    fam = t.split(".")[0]
    text = open(os.path.join(out, f), errors="replace").read().replace("\r", "")
    m = re.search(r"const %s: CostProfile = CostProfile \{.*?ps: \[(.*?)\]," % PROF.get(fam, "NONE"), src, re.S)
    cur = [unit(v) if v.strip() != "None" else None for v in m.group(1).split(",") if v.strip()] if m else []
    lines.append(f"== {t} (profile {PROF.get(fam, '?')})")
    hz = re.search(r"tsc_hz=(\d+)", text)
    hz = int(hz.group(1)) if hz else None
    for op in [n for n in names if n not in WORK.values()]:
        mm = re.search(r"\[cost-profile\] %s median_ps=(\d+) min_ps=(\d+) max_ps=(\d+)" % op, text)
        i = names.index(op) if op in names else None
        prof = cur[i] if i is not None and i < len(cur) else None
        if mm:
            med = int(mm.group(1))
            ratio = f" ratio={med / prof:.2f}x" if prof else ""
            lines.append(f"  {op:12} measured_ps={med} (min {mm.group(2)} max {mm.group(3)}) profile_ps={prof}{ratio}")
        else:
            lines.append(f"  {op:12} measured_ps=n/a profile_ps={prof}")
    agg = {}
    for m2 in re.finditer(r"\[cost\] \S+ op=(\S+) n=(\d+) ticks=(\d+)", text):
        op, n, tk = m2.group(1), int(m2.group(2)), int(m2.group(3))
        a = agg.setdefault(op, [0, 0]); a[0] += n; a[1] += tk
    for op, name in WORK.items():
        if op in agg and agg[op][0]:
            n, tk = agg[op]
            per = tk / n
            prof = cur[names.index(name)] if names.index(name) < len(cur) else None
            ps = ""
            if hz:
                v = per * 1e12 / hz
                ps = f" measured_ps={v:.0f} profile_ps={prof}" + (f" ratio={v / prof:.2f}x" if prof else "")
            lines.append(f"  {name:12} n={n} ticks/op={per:.0f}{ps}")
        else:
            lines.append(f"  {name:12} n/a (op not exercised)")
    tx = [int(x) for x in re.findall(r"tx_pkts=(\d+)", text)]
    rx = [int(x) for x in re.findall(r"rx_pkts=(\d+)", text)]
    stray = re.findall(r"ENA_STRAY_CDESCS[=: ]+(\d+)", text)
    lines.append(f"  ena          tx_pkts={max(tx) if tx else 'n/a'} rx_pkts={max(rx) if rx else 'n/a'} strays={stray[-1] if stray else 'n/a'}")
    v = re.findall(r"^\[verdict\].*$", text, re.M)
    lines.append(f"  verdict      {v[-1] if v else 'MISSING'}")
open(os.path.join(out, "summary.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
PY
  # The console log carries no instance tag line: pass the type per log.
  for log in "$1"/c8[ai].*.serial.log; do
    [[ -f "$log" ]] || continue
    t=$(basename "$log" .serial.log)
    RK_INSTANCE="$t" "$ROOT/scripts/cost-profile-check.py" --profile "${t%%.*}" "$log" 2>&1 | sed "s/^/[calibrate] /" || true
  done
}

if [[ "${1:-}" == --summarize ]]; then
  summarize "${2:?usage: --summarize DIR}"
  exit 0
fi

mkdir -p "$OUT"
if [[ -z "${PREBUILT_IMG:-}" ]]; then
  UEFI_FEATURES="${UEFI_FEATURES:-cost${ROOTFS_TAR:+,workload-bench}}" "$ROOT/scripts/build-uefi-img.sh"
  PREBUILT_IMG="$ROOT/target/rust-kernel-uefi.img"
fi
[[ -f "$PREBUILT_IMG" ]] || { echo "[calibrate] missing image $PREBUILT_IMG" >&2; exit 1; }
n=$(wc -w <<<"$TYPES")
echo "[calibrate] plan: $n instances ($TYPES) in $REGION, image $PREBUILT_IMG, rootfs ${ROOTFS_TAR:-none}"
echo "[calibrate] per-instance TTL ${MAX_WAIT_SECS}s (+guard grace), batch hard cap ${TOTAL_TTL_SECS}s, out $OUT"
if (( DRY )); then
  echo "[calibrate] dry-run: not launching"
  exit 0
fi
if [[ "${RK_CALIBRATE_LAUNCH:-0}" != 1 ]]; then
  echo "[calibrate] refusing to launch $n .metal instances without RK_CALIBRATE_LAUNCH=1" >&2
  exit 2
fi

pids=()
for t in $TYPES; do
  (
    export AWS_METAL_TYPE="$t" PREBUILT_IMG MAX_WAIT_SECS AWS_REGION="$REGION"
    export SUCCESS_PATTERN="${SUCCESS_PATTERN:-self-tests passed}"
    rc=0
    "$ROOT/scripts/aws-metal-boot-test.sh" >"$OUT/$t.run.log" 2>&1 || rc=$?
    iid=$(grep -oE 'instance launched: i-[0-9a-f]+' "$OUT/$t.run.log" | awk '{print $3}' | tail -1)
    [[ -n "$iid" && -f "/tmp/rk-console-$iid.all.log" ]] && cp "/tmp/rk-console-$iid.all.log" "$OUT/$t.serial.log"
    echo "[calibrate] $t rc=$rc instance=${iid:-none}"
  ) &
  pids+=($!)
done

# Batch hard cap: kill every harness still running (their EXIT traps
# terminate the instances on SIGINT; the detached TTL guards stay armed
# regardless).
( sleep "$TOTAL_TTL_SECS"; for p in "${pids[@]}"; do pkill -INT -P "$p" 2>/dev/null || true; done ) &
cap=$!
for p in "${pids[@]}"; do wait "$p" || true; done
kill "$cap" 2>/dev/null || true
AWS_REGION="$REGION" "$ROOT/scripts/aws-reap.sh" || true
summarize "$OUT"
