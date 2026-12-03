#!/usr/bin/env bash
# qab-rustc: KVM A/B of run-qemu-rustc.sh across revs, N boots per rev,
# interleaved (A B A B ...) so runner drift hits both sides equally.
# usage: N=10 scripts/qab-rustc.sh REV_A REV_B...
#   on the laptop prefer: scripts/cloud-qemu.sh scripts/qab-rustc.sh A B
# Per boot it records, from the serial [acct] lines, kernel-side time
# (sys = total - user: exec setup/teardown + syscalls + faults) per workload,
# summed over workloads, plus the cold `rustc --version` cycles. Prints the
# per-rev median/min/max in Mcyc. KVM numbers are A/B evidence only.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${JOB_OUT:-$ROOT/target/qab}"; mkdir -p "$OUT"
WORK="${QAB_WORK:-$ROOT/target/qab-work}"
N="${N:-10}"
declare -A TREE
for R in "$@"; do
  tag=$(echo "$R" | tr -c 'A-Za-z0-9._\n-' '_')
  D="$WORK/$tag"; mkdir -p "$D"
  find "$D" -mindepth 1 -maxdepth 1 ! -name target -exec rm -rf {} +
  git -C "$ROOT" archive "$R" | tar -x -m -C "$D" || { echo "== $R: bad rev"; exit 1; }
  TREE[$R]=$D
done
for i in $(seq 1 "$N"); do
  for R in "$@"; do
    tag=$(echo "$R" | tr -c 'A-Za-z0-9._\n-' '_')
    log="$OUT/qab-$tag-$i.serial.log"
    (cd "${TREE[$R]}" && ./scripts/run-qemu-rustc.sh) > "$log" 2>&1
    rc=$?
    sys=$(awk '/^\[acct\] \/.* total=/{for(k=1;k<=NF;k++){if($k~/^total=/){split($k,a,"=");t=a[2]} if($k~/^user=/){split($k,b,"=");u=b[2]}} s+=t-u} END{print s+0}' "$log")
    cold=$(sed -n 's/.*rustc --version (cold) exited with status=0 (\([0-9]*\) cyc).*/\1/p' "$log" | head -1)
    echo "$R $i rc=$rc sys=$sys cold=${cold:-NA}" | tee -a "$OUT/qab.tsv"
  done
done
echo "== summary (Mcyc; rc!=0 runs excluded)"
for R in "$@"; do
  awk -v r="$R" '$1==r && $3=="rc=0"{split($4,a,"=");split($5,b,"=");s[++n]=a[2];c[n]=b[2]}
    function med(x,n,  i,j,t){for(i=1;i<=n;i++)for(j=i+1;j<=n;j++)if(x[j]<x[i]){t=x[i];x[i]=x[j];x[j]=t} return (n%2)?x[(n+1)/2]:(x[n/2]+x[n/2+1])/2}
    END{if(!n){print r": no passing runs";exit} printf "%s n=%d sys median=%.1f min=%.1f max=%.1f | ", r,n,med(s,n)/1e6,s[1]/1e6,s[n]/1e6; printf "cold rustc median=%.1f\n", med(c,n)/1e6}' "$OUT/qab.tsv"
done
