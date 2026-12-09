#!/usr/bin/env bash
# Only the designated pass code may turn a guest run green.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
for ((rc=0; rc<256; rc++)); do
  got=0; bash "$here/qemu-guest-verdict.sh" "$rc" 2>/dev/null || got=$?
  expected=$rc
  case $rc in 0) expected=1 ;; 33) expected=0 ;; esac
  [[ $got == "$expected" ]] || { echo "status $rc: expected $expected, got $got" >&2; exit 1; }
done
echo 'PASS: all 256 process exit statuses checked'
