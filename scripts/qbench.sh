#!/usr/bin/env bash
# Plain QEMU has no DMAR/IVRS: the kernel fails closed by default, so this
# dev/bench run opts out explicitly (DMA untranslated, NOT an isolation run).
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
# qbench: KVM A/B of the release BIOS-path workload-bench for one or more revs.
# usage: scripts/qbench.sh REV...   (e.g. scripts/qbench.sh fe532dd^ e736d2d)
# Per rev: git archive -> fresh tree, build usertests + rustc rootfs + BIOS image
# (workload-bench), boot in QEMU (2 vCPU, 6 GiB, NVMe boot+rootfs disks), then
# print the [bench-summary] medians in Mcyc. Logs: $OUT/qb-REV.{build,serial}.log
# with OUT=${JOB_OUT:-target/qbench}.
# Rounds: each distinct rev is built once, then booted QBENCH_ROUNDS times
# (default 5) in interleaved order, reversed on alternate rounds (AB BA AB ..),
# so host drift between boots (10-20% observed on cloud KVM) hits every rev
# alike. Per-round serial logs: qb-REV.rK.serial.log (qb-REV.serial.log is
# round 1). scripts/qbench-stats.py then pools [bench-sample] across rounds
# and reports p10/p50/p90, the between-round spread, and the delta vs the
# first rev with a round-resampled bootstrap CI. Repeating a rev on the
# command line (A A) is an A/A control: each copy gets its own logs. Heavy (~20 min/rev): on the laptop prefer
#   scripts/cloud-qemu.sh scripts/qbench.sh REV...
# KVM timings are A/B evidence only; AWS .metal is the source of truth.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${JOB_OUT:-$ROOT/target/qbench}"; mkdir -p "$OUT"
WORK="${QBENCH_WORK:-$ROOT/target/qbench-work}"
SMP="${QBENCH_SMP:-2}" MEM="${QBENCH_MEM:-6144M}"
ROUNDS="${QBENCH_ROUNDS:-5}"
fail=0
TAGS=() REVS=() BASES=() ; declare -A SEEN BUILT
for R in "$@"; do
  tag=$(echo "$R" | tr -c 'A-Za-z0-9._\n-' '_')
  base=$tag; k=2; while [[ -n "${SEEN[$tag]:-}" ]]; do tag="$base.$k"; k=$((k+1)); done
  SEEN[$tag]=1; TAGS+=("$tag"); REVS+=("$R"); BASES+=("$base")
  [[ -n "${BUILT[$base]:-}" ]] && continue
  D="$WORK/$base"; mkdir -p "$D"
  find "$D" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
  git -C "$ROOT" archive "$R" | tar -x -m -C "$D" || { echo "== $R: bad rev"; fail=1; continue; }
  (
    cd "$D"
    set -e
    ./scripts/build-usertests.sh
    ./scripts/build-rustc-rootfs.sh
    RELEASE=1 BIOS_FEATURES=workload-bench BIOS_LAYOUT=hybrid BIOS_IMG_SIZE=256M ./scripts/build-bios-img.sh
  ) > "$OUT/qb-$base.build.log" 2>&1 || { echo "== $R build failed (see $OUT/qb-$base.build.log)"; fail=1; continue; }
  # A missing workload rootfs still boots and "passes" with no workloads.
  if (( $(stat -c %s "$D/target/rustc-rootfs.tar" 2>/dev/null || echo 0) < 100000000 )); then
    echo "== $R rootfs missing or tiny (see $OUT/qb-$base.build.log)"; fail=1; continue
  fi
  BUILT[$base]=1
done
boot() { # rev tag round base
  local R=$1 tag=$2 r=$3 base=$4
  local D="$WORK/$base" log="$OUT/qb-$2.r$3.serial.log"
  RUN="$D/run"; mkdir -p "$RUN"
  cp "$D/target/rust-kernel-bios.img" "$RUN/boot.img"
  rm -f "$RUN/bd.img" "$RUN/rf.img"; truncate -s 64M "$RUN/bd.img"; truncate -s 1G "$RUN/rf.img"
  dd if="$D/target/rustc-rootfs.tar" of="$RUN/rf.img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
  # Console-stall kill (600s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$log"
  "$STALL_RUN" "${QEMU_STALL_SECS:-600}" "$log" \
  timeout 1500 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp "$SMP" -m "$MEM" -nographic -serial stdio -monitor none \
    -drive file="$RUN/boot.img",format=raw,if=ide,snapshot=on \
    -drive file="$RUN/bd.img",format=raw,if=none,id=a -device nvme,serial=bootdisk-sim,drive=a \
    -drive file="$RUN/rf.img",format=raw,if=none,id=b -device nvme,serial=ebs-rootfs,drive=b \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  rc=$?
  grep -aq '^\[bench-summary\]' "$log" || { echo "== $R no [bench-summary] lines"; fail=1; }
  echo "== $R [$tag round $r] rc=$rc profile=$(grep -ao 'build profile: [a-z]*' "$log" | head -1)"
  grep -a "^\[bench-summary\]" "$log" | python3 -c "
import sys,re
for l in sys.stdin:
  m=re.search(r'\] (\S+) n=(\d+) first=\d+ med=(\d+) min=(\d+) max=(\d+) user=(\d+) sys=(\d+) fault=(\d+)',l)
  if not m or int(m[2])<2: continue
  ex=' '.join(re.findall(r'(?:idle~|switches|preempts)=\S+',l))
  print(f'   {m[1]:<24} med/min/max/user/sys/fault', ' '.join(f'{int(x)/1e6:.1f}' for x in m.groups()[2:]),'Mcyc',ex)"
  grep -a '\[getpid-bench\] summary' "$log" | sed 's/^.*\[getpid-bench\]/   getpid_raw/'
  grep -a '\[stat-bench\] summary' "$log" | sed 's/^.*\[stat-bench\] summary/   stat/'
  # Frame-leak gate: workloads must return every frame between repeats
  # (fe532dd leaked ~908 frames per root execve). cargo build/test write
  # target/ into a VFS fork dropped after each repeat; the mmapped outputs'
  # shared page-cache frames are refcounted and freed (shared_freed grows).
  # Gate on frames - shared_ro: live cache entries may legitimately grow by
  # a page when fault-around timing touches a new page of a live file.
  # Keys include label= so the two cargo test fixtures differ. The first
  # sample is warm-up (lazy cache fills/sweeps); repeats 2.. must be flat.
  leaks=$(grep -a '^\[workload\] \(/bin/\(lld-wrap\|concurrency_probe\|realloc_probe\|timed_waits_linux\) \|/bin/cargo \(build\|test\) \)' "$log" | awk '{match($0,/frames_in_use=[0-9]+/); f=substr($0,RSTART+14,RLENGTH-14)+0; if(match($0,/shared_ro=[0-9]+/)) f-=substr($0,RSTART+10,RLENGTH-10); l=""; if(match($0,/label=[^ ]*/)) l=substr($0,RSTART+6,RLENGTH-6); k=$2" "$3"/"l; n[k]++; if(n[k]>2 && f!=last[k]) printf "%s +%d ", k, f-last[k]; last[k]=f}')
  if [[ -n "$leaks" ]]; then echo "== $R FRAME LEAK across repeats: $leaks"; fail=1; fi
  # The shared_ro cache must never more than double (floor 4096 entries, +64
  # slack) across one workload: the auto-sweep bound. Repeats must be flat.
  rogrow=$(grep -a '^\[workload\] .*shared_ro=' "$log" | awk '{match($0,/shared_ro=[0-9]+/); s=substr($0,RSTART+10,RLENGTH-10)+0; if(NR>1){lim=2*(p>4096?p:4096)+64; if(s>lim) printf "%s %d -> %d (limit %d) ", $2, p, s, lim} p=s}')
  if [[ -n "$rogrow" ]]; then echo "== $R SHARED_RO GROWTH beyond 2x: $rogrow"; fail=1; fi
  if grep -aq 'shared_ro cache [0-9]* -> [0-9]*' "$log"; then
    grep -a 'shared_ro cache' "$log" | awk '{for(i=1;i<NF;i++) if($i=="cache"){a=$(i+1); b=$(i+3)} lim=2*(a>4096?a:4096)+64; if(b>lim) {print "syscall_accept " a " -> " b; exit 1}}' || { echo "== $R SHARED_RO GROWTH in syscall_accept"; fail=1; }
  fi
  rm -rf "$RUN"
  [[ $r == 1 ]] && cp "$log" "$OUT/qb-$tag.serial.log"
}
for ((r=1; r<=ROUNDS; r++)); do
  idx=$(seq 0 $((${#TAGS[@]}-1))); (( r % 2 == 0 )) && idx=$(echo "$idx" | tac)
  for i in $idx; do
    [[ -n "${BUILT[${BASES[$i]}]:-}" ]] && boot "${REVS[$i]}" "${TAGS[$i]}" "$r" "${BASES[$i]}"
  done
done
python3 "$ROOT/scripts/qbench-stats.py" "$OUT" "${TAGS[@]}" || fail=1
exit $fail
