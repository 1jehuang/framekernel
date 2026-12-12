#!/usr/bin/env bash
# The guest must explicitly refuse launch, not simply fail to boot.
set -euo pipefail
cd "$(dirname "$0")/.."
log=$(mktemp "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/entropy-boot.XXXXXXXX")
echo "Entropy refusal log: $log"
rc=0
QEMU_CPU=host,-rdrand QEMU_KVM=1 QEMU_EXTRA_ARGS='' scripts/run-qemu.sh >"$log" 2>&1 || rc=$?
[[ $rc == 35 ]]
grep -Fq '[rust-kernel] launch refused: hardware entropy unavailable' "$log"
if grep -Eq 'PANIC|handoff->first user instruction|M32b ok' "$log"; then exit 1; fi
echo 'Entropy refusal before tenant launch: PASS'
