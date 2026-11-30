#!/usr/bin/env bash
# Automated disposable AWS Nitro .metal UEFI boot verification harness.
# Builds the GPT+FAT32 UEFI image, imports it as an EBS snapshot / UEFI AMI,
# boots a disposable .metal instance, checks EC2 serial console output for
# `[rust-kernel]`, and ALWAYS terminates the instance on exit (bounded TTL).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${AWS_METAL_TYPE:-c8i.metal-24xl}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-300}"
INSTANCE_ID=""

cleanup() {
  if [[ -n "$INSTANCE_ID" ]]; then
    echo "[aws-metal] terminating disposable instance $INSTANCE_ID..."
    aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

if [[ "${1:-}" == "--dry-run" ]]; then
  "$ROOT/scripts/build-uefi-img.sh"
  echo "[aws-metal] dry-run ok: UEFI GPT image ready at target/rust-kernel-uefi.img (target: $INSTANCE_TYPE in $REGION, max TTL ${MAX_WAIT_SECS}s)"
  exit 0
fi

: "${AWS_S3_BUCKET:?Set AWS_S3_BUCKET to an S3 bucket for temporary raw image import}"
"$ROOT/scripts/build-uefi-img.sh"
IMG="$ROOT/target/rust-kernel-uefi.img"
KEY="rust-kernel/rust-kernel-uefi-$(date +%s).raw"

echo "[aws-metal] uploading $IMG -> s3://$AWS_S3_BUCKET/$KEY"
aws s3 cp "$IMG" "s3://$AWS_S3_BUCKET/$KEY" --region "$REGION"

echo "[aws-metal] importing EBS snapshot..."
TASK_ID=$(aws ec2 import-snapshot --region "$REGION" \
  --disk-container "Format=raw,UserBucket={S3Bucket=$AWS_S3_BUCKET,S3Key=$KEY}" \
  --query 'ImportTaskId' --output text)

SNAP_ID=""
for _ in $(seq 1 60); do
  STATUS=$(aws ec2 describe-import-snapshot-tasks --region "$REGION" \
    --import-task-ids "$TASK_ID" --query 'ImportSnapshotTasks[0].SnapshotTaskDetail.Status' --output text)
  if [[ "$STATUS" == "completed" ]]; then
    SNAP_ID=$(aws ec2 describe-import-snapshot-tasks --region "$REGION" \
      --import-task-ids "$TASK_ID" --query 'ImportSnapshotTasks[0].SnapshotTaskDetail.SnapshotId' --output text)
    break
  fi
  sleep 5
done
: "${SNAP_ID:?EBS snapshot import timed out}"

AMI_ID=$(aws ec2 register-image --region "$REGION" \
  --name "rust-kernel-uefi-$(date +%s)" \
  --architecture x86_64 --boot-mode uefi --ena-support \
  --root-device-name /dev/xvda \
  --block-device-mappings "DeviceName=/dev/xvda,Ebs={SnapshotId=$SNAP_ID,VolumeType=gp3}" \
  --query 'ImageId' --output text)

echo "[aws-metal] launching disposable $INSTANCE_TYPE ($AMI_ID) with bounded TTL..."
INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --instance-initiated-shutdown-behavior terminate \
  --query 'Instances[0].InstanceId' --output text)

for _ in $(seq 1 $((MAX_WAIT_SECS / 10))); do
  OUT=$(aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --latest --query 'Output' --output text 2>/dev/null || true)
  if echo "$OUT" | grep -q "\[rust-kernel\]"; then
    echo "[aws-metal] SUCCESS: bare-metal serial boot verified!"
    echo "$OUT" | grep "\[rust-kernel\]" | tail -n 20
    exit 0
  fi
  sleep 10
done

echo "[aws-metal] FAILED: timed out waiting for [rust-kernel] serial output" >&2
exit 1
