#!/usr/bin/env bash
set -euo pipefail
check=$(dirname "$0")/check-stackguard-receipt.sh
sys='[stack-guard-test] overflowing the depth-0 syscall stack'
boot='[stack-guard-test] overflowing the BSP boot stack'
fault='[rust-kernel] FATAL kernel stack overflow into guard page: #DF rip=0x1010 rsp=0x2000'
reject() {
  if printf '%s\r\n' "$@" | bash "$check" stack-guard-test /dev/stdin; then
    echo 'accepted incorrect stack guard receipt' >&2; exit 1
  fi
}
printf '%s\r\n' "$sys" "$fault" | bash "$check" stack-guard-test /dev/stdin
printf '%s\r\n' "$boot" "$fault" | bash "$check" stack-guard-test-boot /dev/stdin
reject "$boot" "$fault"
reject "$fault" "$sys"
reject "$sys"
reject "$fault"
reject "$sys" "$sys" "$fault"
reject "$sys" "$fault" "$fault"
reject "$sys" '[rust-kernel] FATAL #DF err=0' "$fault"
echo 'PASS: two stack guard variants and seven incomplete or mismatched receipts'
