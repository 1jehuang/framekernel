#!/usr/bin/env bash
# Interrupt-remapping push gate: boot COMMIT on the cloud runner with VT-d IR
# (run-qemu-iommu-ir.sh) and AMD-Vi IR (run-qemu-amd-iommu-ir.sh) in parallel;
# both must deliver a remapped NVMe MSI-X. On pass records 'ir-gate pass' in
# $(git-common-dir)/rk-gates/<tree>. safe-push requires it when a push touches
# IR_GATE_PATHS (see ir_paths_hit).
# usage: scripts/ir-gate.sh [COMMIT]   (default HEAD)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
c=$(git rev-parse --verify "${1:-HEAD}^{commit}")
t=$(git rev-parse "$c^{tree}")
gates="$(git rev-parse --path-format=absolute --git-common-dir)/rk-gates"
mkdir -p "$gates"
d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/rk-ir-gate.XXXX")
pids=()
for s in iommu-ir amd-iommu-ir; do
  scripts/cloud-qemu.sh --rev "$c" "scripts/run-qemu-$s.sh" >"$d/$s.log" 2>&1 & pids+=($!)
done
fail=0
for i in 0 1; do wait "${pids[$i]}" || fail=1; done
for s in iommu-ir amd-iommu-ir; do
  echo "== $s: $(grep -aE '^(PASS|FAIL)' "$d/$s.log" | tail -1)"
  grep -aE 'NVMe irq_live|rk-job .* rc=' "$d/$s.log" | tail -2
done
if [ $fail != 0 ]; then echo "ir-gate FAIL $c (logs: $d)"; exit 1; fi
printf 'ir-gate pass %s tree=%s at=%s\n' "$c" "$t" "$(date -u +%FT%TZ)" >> "$gates/$t"
echo "ir-gate pass $c"
