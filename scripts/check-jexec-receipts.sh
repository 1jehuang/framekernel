#!/usr/bin/env bash
# Shared serial output is workload evidence, not an authenticated channel.
set -eu
# A typo must not silently turn an intended strict release run into a smoke run.
strict=${3-0}
case "$strict" in
  0|1) ;;
  *) printf 'Invalid strict worker receipt mode: %s (expected 0 or 1)\n' "$strict" >&2; exit 2;;
esac
node=${JCODE_SMOKE_NODE-0}
case "$node" in
  0|1) ;;
  *) printf 'Invalid Node worker receipt mode: %s (expected 0 or 1)\n' "$node" >&2; exit 2;;
esac
case ${2:?expected source or prebuilt} in
  source) id=61-jcode-exec;;
  prebuilt) id=61-jexec-diag;;
  *) exit 2;;
esac
awk -v id="$id" -v strict="$strict" -v node="$node" '
  BEGIN {
    need["[rust-kernel] scripted acceptance " id " passed"]=1
    need["jcode exec-worker: 16 outstanding reads matched their request IDs"]=1
    need["jcode exec-worker: bash-launched MCP stdio exchange and EOF passed, peer edit/read succeeded"]=1
    if (node == 1) need["jcode exec-worker: Node --jitless async filesystem and independent read passed"]=1
    if (id == "61-jcode-exec") {
      need["[rust-kernel] Jcode acceptance: source teardown round 0 passed"]=1
      need["[rust-kernel] Jcode acceptance: source teardown round 1 passed"]=1
    }
    if (strict == 1) {
      need["[rust-kernel] scripted acceptance 59-hook-group passed"]=1
      need["jcode exec-worker: cancelled hook descendant disappeared"]=1
      need["jcode exec-worker: in-flight hook cancelled and reaped, follow-up ID matched"]=1
      need["jcode exec-worker: overlapping peer hook completed after target group was reaped"]=1
      need["jcode exec-worker: overlapping peer hook completed after timed-out group was reaped"]=1
      need["[rust-kernel] scripted acceptance 62-jexec-peer passed"]=1
    }
  }
  { sub(/\r$/, ""); delete need[$0] }
  END { for (m in need) { print "Missing worker receipt: " m > "/dev/stderr"; failed=1 }; exit failed }
' "${1:?expected serial log}"
