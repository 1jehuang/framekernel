# Shared launch flow for sandboxed baselines (gVisor, Firecracker) on the same
# AWS .metal type as aws-linux-baseline.sh. Sourced, not executed.
#
# Caller sets: NAME (log tag/Name tag), INSTANCE_SETUP (bash run as root on the
# instance; sees $DEV, $RUNNER (path to rk-bench-runner), $SAMPLES, $TAR_SHA
# and must print [bench] lines and finally "[$NAME] done").
# Data volume layout: [51200..) rootfs tar, then rk-bench-runner at RUNNER_OFF
# (1 MiB aligned, RUNNER_LEN bytes). Instance self-terminates; detached TTL
# guard enforces the bound; snapshot is deleted on exit.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${AWS_METAL_TYPE:-c7i.metal-24xl}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-3600}"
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

build_runner() {
  # Prebuilt (e.g. by build-4way-inputs-job.sh on the cloud runner): no local rustc.
  if [[ -n "${RK_BENCH_RUNNER:-}" ]]; then RUNNER_BIN="$RK_BENCH_RUNNER"; return 0; fi
  mkdir -p "$ROOT/target/baseline"
  RUNNER_BIN="$ROOT/target/baseline/rk-bench-runner-$$"  # per-pid: launchers may run concurrently
  rustc --edition 2021 --target x86_64-unknown-linux-musl -C opt-level=2 -C strip=symbols \
    -C target-feature=+crt-static -o "$RUNNER_BIN" "$ROOT/scripts/baseline-runner/main.rs"
}

baseline_launch() {
  build_runner
  local tar_len; tar_len=$(stat -c %s "$ROOTFS_TAR")
  RUNNER_OFF=$(( ( (51200 + tar_len) / 1048576 + 1 ) * 1048576 ))
  RUNNER_LEN=$(stat -c %s "$RUNNER_BIN")
  DATA_GIB=$(( (RUNNER_OFF + RUNNER_LEN) / 1073741824 + 1 ))
  (( DATA_GIB >= 32 )) || DATA_GIB=32
  local img="$ROOT/target/aws-rootfs-data-$$.img"
  rm -f "$img"; truncate -s "${DATA_GIB}G" "$img"
  dd if="$ROOTFS_TAR" of="$img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
  dd if="$RUNNER_BIN" of="$img" bs=1M oflag=seek_bytes seek="$RUNNER_OFF" conv=notrunc status=none
  TAR_SHA=$(sha256sum "$ROOTFS_TAR" | cut -c1-16)
  local userdata
  userdata=$(cat <<EOF
#!/bin/bash
exec > >(tee /dev/kmsg /dev/ttyS0) 2>&1
SAMPLES=$SAMPLES; TAR_SHA=$TAR_SHA
echo "[$NAME] boot ok kernel=\$(uname -r) cpus=\$(nproc) tar_sha=$TAR_SHA"
DEV=\$(lsblk -dpno NAME,SIZE | awk '\$2=="${DATA_GIB}G"{print \$1; exit}')
RUNNER=/root/rk-bench-runner
dd if=\$DEV of=\$RUNNER bs=1M iflag=skip_bytes,count_bytes skip=$RUNNER_OFF count=$RUNNER_LEN status=none; chmod +x \$RUNNER
$INSTANCE_SETUP
echo "[$NAME] done"
sleep 5; shutdown -h now
EOF
)
  (( ${#userdata} < 16000 )) || { echo "[$NAME] user-data too large (${#userdata} B)" >&2; exit 1; }
  # RENDER_USERDATA=FILE: write the exact instance script and the data image
  # (RENDER_USERDATA.img), exit with no AWS calls (scripts/rehearse-4way-job.sh).
  if [[ -n "${RENDER_USERDATA:-}" ]]; then
    printf '%s\n' "$userdata" > "$RENDER_USERDATA"; mv "$img" "$RENDER_USERDATA.img"
    echo "DATA_GIB=$DATA_GIB"; exit 0
  fi
  if [[ "${DRY_RUN:-0}" == 1 ]]; then
    echo "[$NAME] DRY_RUN: image ok (runner @$RUNNER_OFF len $RUNNER_LEN, user-data ${#userdata} B)"
    bash -n <<<"$userdata" && echo "[$NAME] DRY_RUN: user-data parses"
    rm -f "$img" "$RUNNER_BIN"; exit 0
  fi
  local ami
  ami=$(aws ssm get-parameter --region "$REGION" \
    --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --query Parameter.Value --output text)
  echo "[$NAME] AL2023 AMI $ami on $INSTANCE_TYPE"
  DATA_SNAP_ID=$(aws ebs start-snapshot --region "$REGION" --volume-size "$DATA_GIB" \
    --description "framekernel-$NAME-data" --tags Key=rk:test,Value=framekernel \
    --query SnapshotId --output text)
  local n; n=$("$ROOT/scripts/ebs-direct-upload.py" "$img" "$DATA_SNAP_ID" "$REGION"); rm -f "$img"
  aws ebs complete-snapshot --region "$REGION" --snapshot-id "$DATA_SNAP_ID" --changed-blocks-count "$n" >/dev/null
  aws ec2 wait snapshot-completed --region "$REGION" --snapshot-ids "$DATA_SNAP_ID"
  echo "[$NAME] data snapshot $DATA_SNAP_ID ready (tar sha256 $TAR_SHA)"

  # SPOT=1: one-time Spot (terminate on interruption), SPOT_MAX_PRICE caps USD/h; TTL guard/reap unchanged.
  SPOT_ARGS=(); [[ "${SPOT:-0}" == 1 ]] && SPOT_ARGS=(--instance-market-options "MarketType=spot,SpotOptions={SpotInstanceType=one-time,InstanceInterruptionBehavior=terminate${SPOT_MAX_PRICE:+,MaxPrice=$SPOT_MAX_PRICE}}")
  INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" --image-id "$ami" --instance-type "$INSTANCE_TYPE" \
    --instance-initiated-shutdown-behavior terminate ${SPOT_ARGS[@]+"${SPOT_ARGS[@]}"} --user-data "$userdata" \
    --block-device-mappings "DeviceName=/dev/sdb,Ebs={SnapshotId=$DATA_SNAP_ID,VolumeType=gp3,VolumeSize=$DATA_GIB,Iops=16000,Throughput=1000,DeleteOnTermination=true}" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=rk:test,Value=framekernel},{Key=rk:expires,Value=$(( $(date +%s) + MAX_WAIT_SECS + 600 ))},{Key=Name,Value=fk-$NAME}]" \
    --query 'Instances[0].InstanceId' --output text)
  echo "[$NAME] launched $INSTANCE_ID"
  local deadline=$(( $(date +%s) + MAX_WAIT_SECS + 180 ))
  setsid nohup "$ROOT/scripts/aws-ttl-guard.sh" "$REGION" "$INSTANCE_ID" "$deadline" "" "" >/dev/null 2>&1 < /dev/null &

  local log="$ROOT/target/$NAME-$INSTANCE_ID.log"
  # get-console-output --latest is a 64 KiB window: append every snapshot so
  # each sample line survives scrolling, and emit what completed even when the
  # TTL kills the run (the report then shows those workloads as n<SAMPLES).
  : > "$log"
  emit() { grep -aE "\[(gvisor|fc|snap-bench-host)[a-z-]*\]" "$log" | sed -E 's/^.*(\[(gvisor|fc|snap-bench-host)[a-z-]*\])/\1/' | awk '!s[$0]++'; }
  for _ in $(seq 1 $((MAX_WAIT_SECS / 15))); do
    aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --latest --query Output --output text >> "$log" 2>/dev/null || true
    if grep -aq "\[$NAME\] done" "$log"; then
      emit
      grep -aq "n=0 FAILED" "$log" && { echo "[$NAME] FAILED: a workload never succeeded (log $log)" >&2; exit 1; }
      exit 0
    fi
    sleep 15
  done
  echo "[$NAME] PARTIAL: timeout; streamed samples so far follow (log $log)" >&2
  emit
  exit 1
}
