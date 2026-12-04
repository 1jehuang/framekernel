#!/usr/bin/env bash
# e1000 MSI through AMD-Vi interrupt remapping (amd-iommu intremap=on, QEMU
# enforces DTE.IV/IntCtl and the IRTE): the external HTTP GET must run
# interrupt-driven (irq_live=true, device_irqs>0, nic_1ms_polls=0) and the
# median irq-mode GET over RUNS boots must finish in under 10 ms.
# usage: scripts/run-qemu-net-amd-ir.sh [RUNS=3]
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS="${1:-3}"
OUT="${JOB_OUT:-$ROOT/target/net-amd-ir}"
mkdir -p "$OUT"
us=()
for i in $(seq 1 "$RUNS"); do
  log="$OUT/net-amd-ir-$i.log"
  IOMMU=amdir "$ROOT/scripts/run-qemu-net.sh" > "$log" 2>&1
  rc=$?
  grep -aq 'interrupt remapping on' "$log" || { echo "FAIL run $i: AMD-Vi IR not on" >&2; exit 1; }
  m=$(grep -a '\[rust-kernel\] e1000 irq_live=' "$log" | head -n1)
  echo "[net-amd-ir] run $i rc=$rc ${m:-NO-MARKER}"
  [[ $rc -eq 0 ]] || { echo "FAIL run $i: rc=$rc" >&2; tail -n 30 "$log" >&2; exit 1; }
  [[ $m =~ irq_live=true\ nic_1ms_polls=0\ device_irqs=([0-9]+).*over\ ([0-9]+)\ us ]] \
    || { echo "FAIL run $i: e1000 GET not interrupt-driven" >&2; exit 1; }
  (( BASH_REMATCH[1] > 0 )) || { echo "FAIL run $i: device_irqs=0 (MSI lost in IRTE/IntCtl)" >&2; exit 1; }
  us+=("${BASH_REMATCH[2]}")
done
med=$(printf '%s\n' "${us[@]}" | sort -n | sed -n "$(( (RUNS + 1) / 2 ))p")
echo "[net-amd-ir] irq-mode GET us: ${us[*]} median=$med"
(( med < 10000 )) || { echo "FAIL: median ${med} us >= 10 ms" >&2; exit 1; }
echo "PASS: e1000 MSI remapped through AMD-Vi IRTE, median ${med} us"
