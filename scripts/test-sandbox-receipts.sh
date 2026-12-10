#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
markers=(46-mount-ns 46-orphan-teardown 46-proc-fd-display 46-proc-task-dirs 46-rooted-handle 47-bwrap)
check() { bash "$here/check-sandbox-receipts.sh" /dev/stdin; }
printf '[rust-kernel] scripted acceptance %s passed\r\n' "${markers[@]}" | check
for omit in "${markers[@]}"; do
  if { for id in "${markers[@]}"; do
    if [[ $id == "$omit" ]]; then printf '[rust-kernel] scripted acceptance %s passed (expected)\n' "$id"; else printf '[rust-kernel] scripted acceptance %s passed\n' "$id"; fi
  done; } | check 2>/dev/null; then echo "incorrectly accepted missing $omit" >&2; exit 1; fi
done
for duplicate in "${markers[@]}"; do
  if printf '[rust-kernel] scripted acceptance %s passed\r\n' "${markers[@]}" "$duplicate" | check 2>/dev/null; then
    echo "incorrectly accepted duplicate $duplicate" >&2; exit 1
  fi
done
echo "PASS: complete sandbox receipt set accepted; incomplete and duplicate sets rejected"
