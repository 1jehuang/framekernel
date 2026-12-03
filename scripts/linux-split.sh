#!/usr/bin/env bash
# linux-split: per-op cost split for the guest workloads on stock Linux, to
# compare against rust-kernel [acct] (user/sys/fault Mcyc, syscall counts).
# Runs the SAME rustc-rootfs.tar binaries/argv/env as aws-linux-baseline.sh,
# pinned to one CPU (taskset -c $CPU), fresh /workspace per sample.
# usage (on a Linux host with perf+strace, root): scripts/linux-split.sh ROOTFS_TAR [OUTDIR]
# Per workload prints: perf stat medians (cycles user/kernel, page-faults,
# task-clock) over $SAMPLES samples, then one `strace -c -f` syscall table.
set -euo pipefail
TAR=$1; OUT=${2:-$PWD/linux-split}; SAMPLES=${SAMPLES:-7}; CPU=${CPU:-2}
R=$(mktemp -d /var/tmp/lsplit.XXXX); mkdir -p "$OUT"
trap 'umount -l "$R/workspace" "$R/proc" "$R/dev" 2>/dev/null || true; rm -rf "$R"' EXIT
tar -x -C "$R" -f "$TAR" 2>/dev/null || true
mkdir -p "$R/proc" "$R/dev" "$R/tmp"; mount -t proc proc "$R/proc"; mount --bind /dev "$R/dev"
cp /usr/bin/env "$R/bin/env" 2>/dev/null || true
ENV="LD_LIBRARY_PATH=/usr/lib HOME=/workspace PATH=/bin TMPDIR=/workspace CARGO_HOME=/workspace/cargo-home RUSTC=/bin/rustc"
cp -a "$R/workspace" "$R/workspace.pristine"
fresh() { umount "$R/workspace" 2>/dev/null || true; rm -rf "$R/workspace.run"; cp -a "$R/workspace.pristine" "$R/workspace.run"; mount --bind "$R/workspace.run" "$R/workspace"; }
cmd() { local cwd=$1; shift; echo taskset -c "$CPU" chroot "$R" /bin/env -i -C "$cwd" $ENV "$@"; }
run() { # name cwd argv...
  local name=$1 cwd=$2; shift 2
  for i in $(seq 0 "$SAMPLES"); do
    fresh
    perf stat -x, -e cycles:u,cycles:k,page-faults,task-clock -o "$OUT/$name.perf.$i" \
      $(cmd "$cwd" "$@") >/dev/null 2>"$OUT/$name.err" || echo "[split] $name sample $i rc=$?"
  done
  fresh
  strace -f -c -S calls -o "$OUT/$name.strace" $(cmd "$cwd" "$@") >/dev/null 2>&1 || true
  python3 - "$OUT" "$name" "$SAMPLES" <<'E'
import sys,statistics as st
o,n,s=sys.argv[1],sys.argv[2],int(sys.argv[3]); v={}
for i in range(1,s+1):  # sample 0 = warm-up
  for l in open(f'{o}/{n}.perf.{i}'):
    p=l.split(',')
    if len(p)>3 and p[0].replace('.','').isdigit(): v.setdefault(p[2],[]).append(float(p[0]))
m={k:st.median(x) for k,x in v.items()}
print(f"[linux-split] {n} user={m.get('cycles:u',0)/1e6:.1f} sys={m.get('cycles:k',0)/1e6:.1f} Mcyc faults={m.get('page-faults',0):.0f} ms={m.get('task-clock',0):.1f}")
E
  awk -v n="$name" 'NR>2 && $NF!="total" && NF>=5 {c=($5 ~ /^[0-9]+$/)?$4:$4; print "[linux-sys] " n " " $NF " calls=" $4 " usecs=" $2}' "$OUT/$name.strace" | head -25
}
run build /workspace/cargo-fixture /bin/cargo build --offline --locked --jobs 1 --package cargo-fixture
for f in "$R"/workspace/acceptance.d/*.run; do
  run "$(basename "$f" .run)" "$(head -n1 "$f")" $(tail -n +2 "$f" | tr '\n' ' ')
done
