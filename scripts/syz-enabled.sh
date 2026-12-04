#!/usr/bin/env bash
# Print fuzz/syzkaller/enabled.txt: syscall_policy::SUPPORTED minus calls that
# can signal or escape the test driver (kill family, pivot_root).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "# Syscalls syzkaller may generate for rust-kernel: syscall_policy::SUPPORTED"
echo "# minus calls that could signal/escape the test driver."
echo "# Regenerate: scripts/syz-enabled.sh > fuzz/syzkaller/enabled.txt"
grep -oE '^\s+(m|ms|l|ls|s)\([0-9]+, "[a-z0-9_]+"' "$ROOT/crates/kernel/src/syscall_policy.rs" \
  | sed -E 's/.*"(.*)"/\1/' | grep -vxE 'kill|tkill|tgkill|rt_sigqueueinfo|pivot_root'
