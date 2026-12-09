#!/usr/bin/env bash
# run-qemu.sh under KVM with PCID but without INVPCID, so the CR4.PGE-toggle
# / CR3-reload TLB fallbacks (tlb::plan_*) run in the gate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -w /dev/kvm ]] || { echo "run-qemu-noinvpcid: needs /dev/kvm (TCG has no PCID)" >&2; exit 1; }
# run-qemu.sh gives extra -cpu options precedence over QEMU_CPU.
[[ -z ${QEMU_EXTRA_ARGS:-} ]] || { echo 'noinvpcid gate forbids QEMU_EXTRA_ARGS overrides' >&2; exit 2; }
mkdir -p "$ROOT/target"
run=$(mktemp -d "$ROOT/target/noinvpcid.XXXXXXXX")
log="$run/serial.log"
echo "noinvpcid evidence: $run"
QEMU_KVM=1 QEMU_CPU='host,+pcid,-invpcid' "$ROOT/scripts/run-qemu.sh" "$@" | tee "$log"
python3 "$ROOT/scripts/check-noinvpcid-log.py" "$log"
