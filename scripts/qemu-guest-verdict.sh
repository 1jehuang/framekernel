#!/usr/bin/env bash
set -eu
rc=${1:?expected QEMU exit status}
# isa-debug-exit(0x10) exits QEMU with (0x10 << 1) | 1 = 33
if [[ "$rc" -eq 33 ]]; then
  exit 0
fi
echo "QEMU exited with unexpected code: $rc" >&2
# QEMU also returns 0 on some shutdown paths without a guest verdict.
# A clean host exit is not the guest's pass marker.
exit "$((rc == 0 ? 1 : rc))"
