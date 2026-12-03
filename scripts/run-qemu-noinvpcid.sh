#!/usr/bin/env bash
# run-qemu.sh under KVM with PCID but without INVPCID, so the CR4.PGE-toggle
# / CR3-reload TLB fallbacks (tlb::plan_*) run in the gate.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -w /dev/kvm ]] || { echo "run-qemu-noinvpcid: needs /dev/kvm (TCG has no PCID)" >&2; exit 1; }
QEMU_CPU="host,-invpcid" exec "$ROOT/scripts/run-qemu.sh" "$@"
