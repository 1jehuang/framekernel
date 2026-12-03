#!/usr/bin/env bash
# Capture Linux's real ENA admin-queue sequence on an AWS instance type, for
# byte-level diffing against hal::ena's `[ena] aq` trace. Boots stock AL2023,
# runs bpftrace on ena_com_execute_admin_command (cmd 64 B + completion 64 B),
# reloads the ena module, prints `[ena-linux]` lines to the serial console and
# self-terminates. Hard TTL guard. Usage: AWS_TYPE=c8a.large scripts/aws-ena-linux-trace.sh
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REGION="${AWS_REGION:-us-east-1}"
TYPE="${AWS_TYPE:-c8a.large}"
MAX_WAIT_SECS="${MAX_WAIT_SECS:-1200}"
INSTANCE_ID=""
trap '[[ -n "$INSTANCE_ID" ]] && aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 || true' EXIT
AMI=$(aws ssm get-parameter --region "$REGION" \
  --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)
USERDATA=$(cat <<'EOF'
#!/bin/bash
exec > >(tee /dev/console /dev/ttyS0) 2>&1
echo "[ena-linux] start $(uname -r)"
( sleep 900; poweroff -f ) &
dnf install -y -q bpftrace >/dev/null 2>&1 || echo "[ena-linux] bpftrace install failed"
modinfo ena | grep -E '^(version|filename)' | sed 's/^/[ena-linux] /'
lspci -nn | grep -i ethernet | sed 's/^/[ena-linux] /'
cat > /tmp/t.bt <<'BT'
kprobe:ena_com_execute_admin_command { @cmd[tid] = arg1; @comp[tid] = arg3; }
kretprobe:ena_com_execute_admin_command /@cmd[tid]/ {
  printf("[ena-linux] aq ret=%d cmd=%r\n", retval, buf(@cmd[tid], 64));
  printf("[ena-linux] aq comp=%r\n", buf(@comp[tid], 64));
  delete(@cmd[tid]); delete(@comp[tid]);
}
BT
BPFTRACE_MAX_STRLEN=200 bpftrace /tmp/t.bt > /tmp/bt.log 2>&1 &
sleep 20
# unbind/bind, not modprobe -r: kprobes on module symbols die with the module.
BDF=$(basename "$(readlink -f /sys/class/net/*/device | grep -m1 .)")
echo "[ena-linux] rebind $BDF"
echo "$BDF" > /sys/bus/pci/drivers/ena/unbind; sleep 2
echo "$BDF" > /sys/bus/pci/drivers/ena/bind
sleep 15
kill -INT %2 2>/dev/null || pkill -INT bpftrace; sleep 2
grep -a ena-linux /tmp/bt.log; grep -av ena-linux /tmp/bt.log | head -5 | sed 's/^/[ena-linux] bt /'
dmesg | grep -i ena | tail -30 | sed 's/^/[ena-linux] dmesg /'
echo "[ena-linux] done"
sync; sleep 60; poweroff -f
EOF
)
INSTANCE_ID=$(aws ec2 run-instances --region "$REGION" --image-id "$AMI" --instance-type "$TYPE" \
  --instance-initiated-shutdown-behavior terminate --user-data "$USERDATA" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=rk:test,Value=framekernel},{Key=rk:expires,Value=$(( $(date +%s) + MAX_WAIT_SECS + 600 ))},{Key=Name,Value=fk-ena-linux-trace}]" \
  --query 'Instances[0].InstanceId' --output text)
echo "[ena-trace] $TYPE $AMI launched $INSTANCE_ID"
setsid nohup "$ROOT/scripts/aws-ttl-guard.sh" "$REGION" "$INSTANCE_ID" "$(( $(date +%s) + MAX_WAIT_SECS ))" "" "" >/dev/null 2>&1 < /dev/null &
LOG="/tmp/ena-linux-trace-$INSTANCE_ID.log"
for _ in $(seq 1 $((MAX_WAIT_SECS / 20))); do
  sleep 20
  aws ec2 get-console-output --region "$REGION" --instance-id "$INSTANCE_ID" --latest --query Output --output text > "$LOG" 2>/dev/null || true
  grep -q '\[ena-linux\] done' "$LOG" && break
done
grep -a '\[ena-linux\]' "$LOG" | sed 's/^.*\[ena-linux\]/[ena-linux]/' | awk '!s[$0]++'
echo "[ena-trace] log $LOG"
