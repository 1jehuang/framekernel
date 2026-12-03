#!/usr/bin/env bash
# Reap leaked rust-kernel test resources. Only touches instances tagged
# rk:test=rust-kernel (legacy) or rk:test=framekernel whose rk:expires epoch has passed, plus self-owned AMIs
# and snapshots tagged the same way and older than the TTL. --dry-run lists only.
set -euo pipefail
REGION="${AWS_REGION:-us-east-1}"
DRY=0; [[ "${1:-}" == --dry-run ]] && DRY=1
now=$(date +%s)
aws ec2 describe-instances --region "$REGION" \
  --filters Name=tag:rk:test,Values=rust-kernel,framekernel Name=instance-state-name,Values=pending,running,stopping,stopped \
  --query "Reservations[].Instances[].[InstanceId, Tags[?Key=='rk:expires'].Value | [0], Tags[?Key=='rk:test'].Value | [0], Tags[?Key=='jcode:managed'].Value | [0]]" --output text |
while read -r iid exp tv jm; do
  [[ -z "$iid" ]] && continue
  # Never touch Jcode-managed instances, even if mis-tagged as ours.
  if [[ "$jm" != None && -n "$jm" ]]; then echo "[reap] skip $iid (jcode:managed=$jm)"; continue; fi
  (( DRY )) && echo "[reap] match $iid rk:test=$tv"
  if [[ "$exp" =~ ^[0-9]+$ ]] && (( exp > now )); then echo "[reap] keep $iid (expires in $((exp-now))s)"; continue; fi
  echo "[reap] expired $iid (rk:expires=$exp)"
  (( DRY )) || aws ec2 terminate-instances --region "$REGION" --instance-ids "$iid" >/dev/null
done
TTL="${REAP_RESOURCE_TTL_SECS:-7200}"
aws ec2 describe-images --region "$REGION" --owners self --filters Name=tag:rk:test,Values=rust-kernel,framekernel \
  --query 'Images[].[ImageId,CreationDate]' --output text |
while read -r ami created; do
  [[ -z "$ami" ]] && continue
  (( now - $(date -d "$created" +%s) < TTL )) && continue
  echo "[reap] old AMI $ami"; (( DRY )) || aws ec2 deregister-image --region "$REGION" --image-id "$ami"
done
aws ec2 describe-snapshots --region "$REGION" --owner-ids self --filters Name=tag:rk:test,Values=rust-kernel,framekernel \
  --query 'Snapshots[].[SnapshotId,StartTime]' --output text |
while read -r snap started; do
  [[ -z "$snap" ]] && continue
  (( now - $(date -d "$started" +%s) < TTL )) && continue
  echo "[reap] old snapshot $snap"; (( DRY )) || aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$snap" || true
done
