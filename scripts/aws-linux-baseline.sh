#!/usr/bin/env bash
# Matched Linux baseline for the guest rustc/Cargo workload on the same AWS
# .metal instance type. Boots stock Amazon Linux 2023, attaches the SAME
# rustc-rootfs.tar (identical rustc/cargo/ld.lld/glibc binaries and inputs) as
# a second EBS volume, extracts it, and runs the same argv/env inside a chroot
# pinned to one CPU (the rust-kernel guest runs workloads on one CPU). Each
# sample starts from a fresh copy of the pristine /workspace (outside the timed
# region), mirroring the guest's fresh CoW fork per sample. Results go to the
# EC2 serial console as `[linux-bench]` lines. Instance self-terminates and a
# detached TTL guard enforces the bound.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${AWS_METAL_TYPE:-c7i.metal-24xl}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-2400}"
SAMPLES="${SAMPLES:-7}"
ROOTFS_TAR="${ROOTFS_TAR:-$ROOT/target/rustc-rootfs.tar}"
INSTANCE_ID=""; DATA_SNAP_ID=""

cleanup() {
  [[ -n "$INSTANCE_ID" ]] && aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 || true
  if [[ -n "$DATA_SNAP_ID" ]]; then
    for _ in 1 2 3 4 5 6; do
      aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$DATA_SNAP_ID" >/dev/null 2>&1 && break
      sleep 20
    done
  fi
}
trap cleanup EXIT

if [[ "${DRY_RUN:-0}" == 1 ]]; then
  [[ -f "$ROOTFS_TAR" ]] || { echo "[linux-baseline] DRY_RUN: missing $ROOTFS_TAR" >&2; exit 1; }
  tar -tf "$ROOTFS_TAR" | grep -q 'workspace/std-rustc.argv' || { echo "[linux-baseline] DRY_RUN: tar lacks std-rustc.argv" >&2; exit 1; }
  echo "[linux-baseline] DRY_RUN ok: $ROOTFS_TAR ($(tar -tf "$ROOTFS_TAR" | grep -c 'acceptance.d/.*\.run$') acceptance specs) on $INSTANCE_TYPE"
  exit 0
fi
DATA_GIB=$(( ($(stat -c %s "$ROOTFS_TAR") + 51200) / 1073741824 + 1 ))
# gp3 Iops=16000 requires >= 32 GiB (500 IOPS/GiB); identical to aws-metal-boot-test.sh.
(( DATA_GIB >= 32 )) || DATA_GIB=32
TAR_SHA=$(sha256sum "$ROOTFS_TAR" | cut -c1-16)

USERDATA=$(cat <<EOF
#!/bin/bash
exec > >(tee /dev/kmsg /dev/ttyS0) 2>&1
log() { echo "[linux-bench] \$*"; }
log "boot ok kernel=\$(uname -r) cpus=\$(nproc) tar_sha=$TAR_SHA"
DEV=\$(lsblk -dpno NAME,SIZE | awk '\$2=="${DATA_GIB}G"{print \$1; exit}')
mkdir -p /rk0
tail -c +51201 "\$DEV" | tar -x -C /rk0 2>/dev/null || true
mkdir -p /rk0/proc /rk0/dev /rk0/tmp; mount -t proc proc /rk0/proc; mount --bind /dev /rk0/dev
# NAME.userns specs (mount/user namespaces, e.g. bwrap) cannot run under chroot:
# Linux refuses unshare(CLONE_NEWUSER) with EPERM for any chrooted process,
# root included. For those only, a holder process keeps a mount namespace whose
# real root is /rk0 (pivot_root, slave of /rk0 so fresh()'s per-sample
# workspace bind propagates in) and the sample enters it with nsenter -m -r
# instead of chroot, so it sees exactly what a normal root shell on a host sees.
# Privilege: everything runs as root (EC2 user-data); no sysctl changes.
mount --rbind /rk0 /rk0; mount --make-rshared /rk0; mkdir -p /rk0/.oldroot
cp /usr/bin/sleep /rk0/bin/sleep
unshare -m --propagation slave bash -c 'cd /rk0 && pivot_root . .oldroot && /.oldroot/lib64/ld-linux-x86-64.so.2 --library-path /.oldroot/usr/lib64 /.oldroot/usr/bin/umount -l /.oldroot; LD_LIBRARY_PATH=/usr/lib exec /bin/sleep infinity' & UH=\$!
sleep 1; [ -e /proc/\$UH/root/workspace ] && ! [ -e /proc/\$UH/root/.oldroot/usr ] || log "WARN userns holder failed; NAME.userns specs will fail"
ENV="LD_LIBRARY_PATH=/usr/lib HOME=/workspace PATH=/bin TMPDIR=/workspace CARGO_HOME=/workspace/cargo-home RUSTC=/bin/rustc"
fresh() { rm -rf /rk0/workspace.run; cp -a /rk0/workspace /rk0/workspace.run; mount --bind /rk0/workspace.run /rk0/workspace; }
done_() { umount /rk0/workspace; }
# Children user/sys CPU, i.e. getrusage(RUSAGE_CHILDREN) via the bash 'times'
# builtin (ms resolution). Must run in this shell, not a subshell (a forked
# subshell has fresh rusage), hence the temp file. Sets CU/CS in ns.
tons() { local m=\${2%%m*} r=\${2#*m}; r=\${r%s}; printf -v "\$1" '%d' \$(( (m*60 + 10#\${r%.*})*1000000000 + 10#\${r#*.}*1000000 )); }
cpu_ns() { times > /tmp/times; local u s; { read -r _; read -r u s; } < /tmp/times; tons CU \$u; tons CS \$s; }
# WATCHDOG-BEGIN per-workload hard timeout. One watchdog loop, started once and
# pinned to CPU 0 (workloads run on CPU 2), wakes each second with builtins
# only (no fork). wd_start (before t0) stamps /tmp/wd.busy; if a sample runs
# past WORKLOAD_TIMEOUT the loop SIGKILLs every process rooted at WD_ROOT (the
# chroot), so it returns and is logged TIMEOUT. wd_stop (after t1 and cpu_ns)
# clears the stamp and reaps survivors the workload left behind (e.g. orphans).
# Nothing new runs inside t0..t1.
WORKLOAD_TIMEOUT=\${WORKLOAD_TIMEOUT:-1800} WD_ROOT=\${WD_ROOT:-/rk0} WD_SELF=\$\$
wd_kill() { local p; for p in /proc/[0-9]*; do p=\${p#/proc/}
  [ "\$p" = 1 ] || [ "\$p" = "\$WD_SELF" ] || [ "\$p" = "\${WD:-}" ] || [ "\$p" = "\$BASHPID" ] || [ "\$p" = "\${UH:-}" ] && continue
  [ /proc/\$p/root -ef "\$WD_ROOT" ] && kill -9 \$p 2>/dev/null; done; true; }
: > /tmp/wd.busy; rm -f /tmp/wd.fifo; mkfifo /tmp/wd.fifo
( while :; do read -r -t 1 _ <> /tmp/wd.fifo; s=; read -r s < /tmp/wd.busy
    printf -v now '%(%s)T' -1
    if [ -n "\$s" ] && (( now - s >= WORKLOAD_TIMEOUT )); then : > /tmp/wd.fired; : > /tmp/wd.busy; wd_kill; fi
  done ) & WD=\$!
taskset -p -c 0 \$WD >/dev/null 2>&1 || true
wd_start() { rm -f /tmp/wd.fired; printf '%(%s)T\n' -1 > /tmp/wd.busy; }
wd_stop() { : > /tmp/wd.busy; wd_kill; }
# WATCHDOG-END
run() { # name cwd argv...   (USERNS=1: enter the pivoted namespace, not chroot)
  local name=\$1 cwd=\$2; shift 2
  [ "\${USERNS:-0}" = 1 ] && log "\$name root=nsenter-pivot (chroot blocks CLONE_NEWUSER) uid=0"
  for i in \$(seq 0 $SAMPLES); do
    fresh
    cpu_ns; u0=\$CU s0=\$CS
    wd_start
    if [ "\${USERNS:-0}" = 1 ]; then
    t0=\$(date +%s%N)
    LD_LIBRARY_PATH=/usr/lib taskset -c 2 nsenter -t \$UH -m -r /bin/env -i -C "\$cwd" \$ENV "\$@" >/dev/null 2>/tmp/err; rc=\$?
    t1=\$(date +%s%N)
    else
    t0=\$(date +%s%N)
    LD_LIBRARY_PATH=/usr/lib taskset -c 2 chroot /rk0 /bin/env -i -C "\$cwd" \$ENV "\$@" >/dev/null 2>/tmp/err; rc=\$?
    t1=\$(date +%s%N)
    fi
    cpu_ns
    wd_stop
    done_
    if [ -e /tmp/wd.fired ]; then
      log "\$name sample=\$i rc=124 TIMEOUT ns=\$((t1-t0))"; log "[bench-summary] \$name n=0 TIMEOUT"; return
    fi
    [ \$i -eq 0 ] && { log "\$name warmup rc=\$rc ns=\$((t1-t0))"; continue; }
    log "\$name sample=\$i rc=\$rc ns=\$((t1-t0)) user_ns=\$((CU-u0)) sys_ns=\$((CS-s0))"
    [ \$rc -ne 0 ] && head -c 400 /tmp/err
  done
}
# The rootfs has no shell; host coreutils env (dynamically linked against the
# rootfs glibc via LD_LIBRARY_PATH) sets cwd/env and execs the tool.
cp /usr/bin/env /rk0/bin/env
run rustc_version / /bin/rustc --version
run std_link / \$(tr '\n' ' ' < /rk0/workspace/std-rustc.argv)
run cargo_build /workspace/cargo-fixture /bin/cargo build --offline --locked --jobs 1 --package cargo-fixture
# Same scripted acceptance workloads the guest runs (acceptance.d/NAME.run:
# cwd on line 1, argv after), e.g. 20-cargo-test, 30-cargo-vendor-test.
for f in /rk0/workspace/acceptance.d/*.run; do
  if [ -e "\${f%.run}.raw" ]; then # self-sampling (fork_rss): once, output tagged
    s=\$(basename \$f .run); fresh; wd_start
    LD_LIBRARY_PATH=/usr/lib taskset -c 2 chroot /rk0 /bin/env -i -C "\$(head -n1 \$f)" \$ENV \$(tail -n +2 \$f | tr '\n' ' ') 2>/tmp/err | while read -r l; do log "\$l"; done; rc=\${PIPESTATUS[0]}
    wd_stop; [ -e /tmp/wd.fired ] && rc="124 TIMEOUT"
    log "raw_\$s rc=\$rc sha=\$(sha256sum /rk0\$(sed -n 2p \$f) | cut -c1-16)"; done_
    continue
  fi
  [ -e "\${f%.run}.once" ] && continue # rk-internal sampled (snap_bench)
  [ -e "\${f%.run}.rkonly" ] && { log "[bench-summary] scripted_\$(basename \$f .run) n=0 SKIPPED rk-only"; continue; } # rk-guest-only acceptance
  USERNS=0; [ -e "\${f%.run}.userns" ] && USERNS=1
  USERNS=\$USERNS run "scripted_\$(basename \$f .run)" "\$(head -n1 \$f)" \$(tail -n +2 \$f | tr '\n' ' ')
done
kill \$UH 2>/dev/null; umount -l /rk0 2>/dev/null # drop the rbind; the original proc/dev mounts remain for below
# Live-snapshot bench (CRIU), only in a SNAP_BENCH=1 rootfs.
umount /rk0/dev /rk0/proc 2>/dev/null || true
[ -f /rk0/opt/snap/run.sh ] && bash /rk0/opt/snap/run.sh criu /rk0
log "done"
sleep 5; shutdown -h now
EOF
)
# RENDER_USERDATA=FILE: write the exact instance script and exit, no AWS calls
# (scripts/rehearse-4way-job.sh runs it on the cloud runner).
if [[ -n "${RENDER_USERDATA:-}" ]]; then
  printf '%s\n' "$USERDATA" > "$RENDER_USERDATA"; echo "DATA_GIB=$DATA_GIB"; exit 0
fi

AMI=$(aws ssm get-parameter --region "$REGION" \
  --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --query Parameter.Value --output text)
echo "[linux-baseline] AL2023 AMI $AMI on $INSTANCE_TYPE"
DATA_IMG="$ROOT/target/aws-rootfs-data-$$.img"
rm -f "$DATA_IMG"; truncate -s "${DATA_GIB}G" "$DATA_IMG"
dd if="$ROOTFS_TAR" of="$DATA_IMG" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
DATA_SNAP_ID=$(aws ebs start-snapshot --region "$REGION" --volume-size "$DATA_GIB" \
  --description framekernel-linux-baseline-data --tags Key=rk:test,Value=framekernel \
  --query SnapshotId --output text)
N=$("$ROOT/scripts/ebs-direct-upload.py" "$DATA_IMG" "$DATA_SNAP_ID" "$REGION"); rm -f "$DATA_IMG"
aws ebs complete-snapshot --region "$REGION" --snapshot-id "$DATA_SNAP_ID" --changed-blocks-count "$N" >/dev/null
aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "$DATA_SNAP_ID"
echo "[linux-baseline] data snapshot $DATA_SNAP_ID ready (tar sha256 $TAR_SHA)"

# SPOT=1: one-time Spot (terminate on interruption), SPOT_MAX_PRICE caps USD/h; TTL guard/reap unchanged.
SPOT_ARGS=(); [[ "${SPOT:-0}" == 1 ]] && SPOT_ARGS=(--instance-market-options "MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate${SPOT_MAX_PRICE:+,MaxPrice=$SPOT_MAX_PRICE}}")
INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" --image-id "$AMI" --instance-type "$INSTANCE_TYPE" \
  --instance-initiated-shutdown-behavior terminate ${SPOT_ARGS[@]+"${SPOT_ARGS[@]}"} --user-data "$USERDATA" \
  --block-device-mappings "DeviceName=/dev/sdb,Ebs={SnapshotId=$DATA_SNAP_ID,VolumeType=gp3,VolumeSize=$DATA_GIB,Iops=16000,Throughput=1000,DeleteOnTermination=true}" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=rk:test,Value=framekernel},{Key=rk:expires,Value=$(( $(date +%s) + MAX_WAIT_SECS + 600 ))},{Key=Name,Value=fk-linux-baseline}]" \
  --query 'Instances[0].InstanceId' --output text)
echo "[linux-baseline] launched $INSTANCE_ID"
DEADLINE=$(( $(date +%s) + MAX_WAIT_SECS + 180 ))
setsid nohup "$ROOT/scripts/aws-ttl-guard.sh" "$REGION" "$INSTANCE_ID" "$DEADLINE" "" "" >/dev/null 2>&1 < /dev/null &

LOG="$ROOT/target/linux-baseline-$INSTANCE_ID.log"
# get-console-output --latest is a 64 KiB window: append every snapshot so each
# sample line survives scrolling, and emit what completed even on a TTL kill.
: > "$LOG"
emit() { grep -aE "\[(linux-bench|linux-snap|snap-bench-host)\]" "$LOG" | sed -E 's/^.*(\[(linux-bench|linux-snap|snap-bench-host)\])/\1/' | awk '!s[$0]++'; }
for i in $(seq 1 $((MAX_WAIT_SECS / 15))); do
  aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --latest --query Output --output text >> "$LOG" 2>/dev/null || true
  if grep -aq "\[linux-bench\] done" "$LOG"; then
    emit
    exit 0
  fi
  sleep 15
done
echo "[linux-baseline] PARTIAL: timeout; streamed samples so far follow (log $LOG)" >&2
emit
exit 1
