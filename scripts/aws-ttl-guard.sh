#!/usr/bin/env bash
# Detached hard-TTL guard for one disposable test instance (+ its AMI/snapshot).
# Sleeps until the deadline, then retries terminate-instances with capped
# exponential backoff until EC2 reports shutting-down/terminated. Survives the
# harness being killed (launch via setsid nohup). Usage:
#   aws-ttl-guard.sh REGION INSTANCE_ID DEADLINE_EPOCH [AMI_ID] [SNAP_ID]
set -u
REGION="$1"; IID="$2"; DEADLINE="$3"; AMI="${4:-}"; SNAP="${5:-}"
LOG="${AWS_GUARD_LOG:-/tmp/rk-aws-guard-$IID.log}"
exec >>"$LOG" 2>&1
echo "[guard] $(date -u +%FT%TZ) armed for $IID, deadline $(date -u -d @"$DEADLINE" +%FT%TZ)"
now=$(date +%s); (( DEADLINE > now )) && sleep $(( DEADLINE - now ))
delay=5
confirmed=0
for attempt in $(seq 1 200); do
  state=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$IID" \
    --query 'Reservations[0].Instances[0].State.Name' --output text 2>/dev/null || echo unknown)
  if [[ "$state" == shutting-down || "$state" == terminated ]]; then
    echo "[guard] $IID is $state after $attempt checks"; confirmed=1; break
  fi
  # Refuse to touch anything not tagged as ours.
  tag=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$IID" \
    --query "Reservations[0].Instances[0].Tags[?Key=='rk:test'].Value | [0]" --output text 2>/dev/null || echo "")
  if ! jm=$(aws ec2 describe-instances --region "$REGION" --instance-ids "$IID" \
    --query "length(Reservations[0].Instances[0].Tags[?Key=='jcode:managed'])" --output text 2>/dev/null) || [[ ! "$jm" =~ ^(0|[1-9][0-9]*)$ ]]; then
    echo "[guard] cannot establish managed status, retrying"
  elif [[ "$jm" != 0 ]]; then echo "[guard] $IID is jcode:managed, refusing"; exit 1
  elif [[ "$tag" == rust-kernel || "$tag" == framekernel ]]; then
    echo "[guard] attempt $attempt: state=$state, terminating"
    aws ec2 terminate-instances --region "$REGION" --instance-ids "$IID" >/dev/null 2>&1 || true
  elif [[ "$state" != unknown ]]; then
    echo "[guard] $IID not tagged rk:test=rust-kernel|framekernel (tag=$tag), refusing"; exit 1
  fi
  sleep "$delay"; delay=$(( delay * 2 > 300 ? 300 : delay * 2 ))
done
(( confirmed )) || { echo "[guard] termination not confirmed; retaining artifacts"; exit 1; }
for i in $(seq 1 60); do
  [[ -z "$AMI" ]] || aws ec2 deregister-image --region "$REGION" --image-id "$AMI" >/dev/null 2>&1 && AMI=""
  [[ -n "$AMI" ]] || { [[ -z "$SNAP" ]] || aws ec2 delete-snapshot --region "$REGION" --snapshot-id "$SNAP" >/dev/null 2>&1 && SNAP=""; }
  [[ -z "$AMI$SNAP" ]] && break
  sleep 30
done
echo "[guard] done (leftover ami=$AMI snap=$SNAP)"
