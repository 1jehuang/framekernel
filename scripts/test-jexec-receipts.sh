#!/usr/bin/env bash
# Each strict marker is independent: a passing follow-up is not proof that
# the shell, descendant, or overlapping peer survived the right lifecycle.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
for mode in source prebuilt; do
  stem=61-jcode-exec; [[ $mode == source ]] || stem=61-jexec-diag
  cat > "$d/complete" <<EOF
[rust-kernel] scripted acceptance $stem passed
jcode exec-worker: 16 outstanding reads matched their request IDs
jcode exec-worker: bash-launched MCP stdio exchange and EOF passed, peer edit/read succeeded
[rust-kernel] scripted acceptance 59-hook-group passed
jcode exec-worker: cancelled hook descendant disappeared
jcode exec-worker: in-flight hook cancelled and reaped, follow-up ID matched
jcode exec-worker: overlapping peer hook completed after target group was reaped
jcode exec-worker: overlapping peer hook completed after timed-out group was reaped
[rust-kernel] scripted acceptance 62-jexec-peer passed
EOF
  head -n 3 "$d/complete" > "$d/smoke"
  if [[ $mode == source ]]; then
    for round in 0 1; do
      echo "[rust-kernel] Jcode acceptance: source teardown round $round passed" >> "$d/complete"
      echo "[rust-kernel] Jcode acceptance: source teardown round $round passed" >> "$d/smoke"
    done
  fi
  bash "$here/check-jexec-receipts.sh" "$d/complete" "$mode" 1
  bash "$here/check-jexec-receipts.sh" "$d/smoke" "$mode" 0
  for invalid in '' true 01 2; do
    rc=0
    bash "$here/check-jexec-receipts.sh" "$d/smoke" "$mode" "$invalid" 2> "$d/error" || rc=$?
    [[ $rc == 2 ]] || { echo "unexpected status $rc for invalid strict flag '$invalid'" >&2; exit 1; }
  done
  if JCODE_SMOKE_NODE=1 bash "$here/check-jexec-receipts.sh" "$d/complete" "$mode" 1 2> "$d/error"; then
    echo "$mode accepted missing Node receipt" >&2; exit 1
  fi
  cp "$d/complete" "$d/node"
  echo 'jcode exec-worker: Node --jitless async filesystem and independent read passed' >> "$d/node"
  JCODE_SMOKE_NODE=1 bash "$here/check-jexec-receipts.sh" "$d/node" "$mode" 1
  lines=$(wc -l < "$d/complete")
  for ((i=1; i<=lines; i++)); do
    sed "${i}d" "$d/complete" > "$d/incomplete"
    if bash "$here/check-jexec-receipts.sh" "$d/incomplete" "$mode" 1 2> "$d/error"; then
      echo "$mode accepted missing marker $i" >&2; exit 1
    fi
    grep -Fq "$(sed -n "${i}p" "$d/complete")" "$d/error"
  done
done
echo 'PASS: strict source and prebuilt receipts reject each missing lifecycle marker'
# Only diagnose the Node code-page failure, not unrelated native aborts.
printf '%s\n' 'Node probe failed: Check failed: 12 == OS::SetPermissions SetPermissionsOnExecutableMemoryChunk' > "$d/fatal"
bash "$here/diagnose-node-jit.sh" "$d/fatal" | grep -Fq '/bin/node --jitless'
sed 's/SetPermissionsOnExecutableMemoryChunk/AllocateDataPage/' "$d/fatal" > "$d/other"
[[ -z $(bash "$here/diagnose-node-jit.sh" "$d/other") ]]
