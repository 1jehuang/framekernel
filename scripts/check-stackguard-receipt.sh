#!/usr/bin/env bash
set -eu
case "$1" in
  stack-guard-test) trigger='depth-0 syscall stack';;
  stack-guard-test-boot) trigger='BSP boot stack';;
  *) exit 2;;
esac
awk -v want="[stack-guard-test] overflowing the $trigger" '
  { sub(/\r$/, "") }
  /^\[stack-guard-test\]/ { if ($0 != want || state != 0) bad=1; state=1 }
  /^\[rust-kernel\] FATAL/ {
    if (state != 1 || $0 !~ /^\[rust-kernel\] FATAL kernel stack overflow into guard page: #DF rip=0x[0-9a-f]+ rsp=0x[0-9a-f]+$/) bad=1
    state=2
  }
  END { exit (bad || state != 2) }
' "$2"
