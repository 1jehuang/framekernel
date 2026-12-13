#!/usr/bin/env bash
# Exercise the production gate with synthetic serial, without claiming a boot.
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d/scripts" "$d/bin"
cp scripts/check-dma-ledger.py "$d/scripts/"
cp scripts/run-qemu-{iommu,amd-iommu}.sh "$d/scripts/"
cat > "$d/scripts/run-qemu.sh" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' 'IOMMU: VT-d unit 0 at test translating' 'IOMMU: attached test to domain' 'IOMMU ok: VT-d blocked NVMe DMA to unmapped frame' "$ROWS"
exit "${BOOT_RC:-0}"
MOCK
chmod +x "$d/scripts/run-qemu.sh"
cp "$d/scripts/run-qemu.sh" "$d/scripts/run-qemu-bios.sh"
check() {
  local rc=0
  ROWS="$2" bash "$d/scripts/${runner:-run-qemu-iommu.sh}" "${@:4}" > "$d/output" 2>&1 || rc=$?
  if [[ $rc != "$1" ]] || ! grep -Fq "$3" "$d/output"; then cat "$d/output" >&2; return 1; fi
}
good='[verdict] dma_ledger=64/4096'
for ending in '' $'\r' $'\r\r\n'; do
  printf '%s%s' "$good" "$ending" > "$d/torn"
  if python3 scripts/check-dma-ledger.py "$d/torn"; then exit 1; fi
done
printf '%s\r\n' "$good" > "$d/framed"
python3 scripts/check-dma-ledger.py "$d/framed"
check 0 "$good" '64/4096'
check 0 '[verdict] dma_ledger=0/1' '0/1'
check 0 '[verdict] dma_ledger=0/18446744073709551615' '0/18446744073709551615'
for n in 0/18446744073709551616 18446744073709551616/1 0/100000000000000000000; do
  check 1 "[verdict] dma_ledger=$n" 'malformed DMA ledger'
done
for n in 65/4096 2/1; do check 1 "[verdict] dma_ledger=$n" 'excessive retained grants'; done
for n in 0/0 01/4096 3/64junk; do check 1 "[verdict] dma_ledger=$n" 'malformed DMA ledger'; done
for rows in '' "$good dma_ledger=1/4096" "$good"$'\n'"$good"; do check 1 "$rows" 'expected one verdict'; done
BOOT_RC=1 check 1 "$good" 'kernel boot rc=1'
printf '#!/bin/sh\n/usr/bin/tee "$@" || exit 1\nexit 1\n' > "$d/bin/tee"; chmod +x "$d/bin/tee"
PATH="$d/bin:$PATH" check 1 "$good" 'serial log not retained'
runner=run-qemu-amd-iommu.sh
export AMD_IOMMU_MODE=amd AMD_IOMMU_LOG="$d/amd.serial"
amd=$'IOMMU: AMD-Vi unit 0 at test translating\nIOMMU: attached test to domain 1 (AMD-Vi)\nIOMMU ok: AMD-Vi blocked NVMe DMA to unmapped frame\nP0 DMA pin\nAMD-Vi unit at test lacks interrupt remapping'
drain='[rust-kernel] DMA drain: user and device claims refused at counts 2 and 1'
for bad in '' "$drain FAILED" "$drain"$'\n'"$drain"; do
  check 1 "$amd"$'\n'"$bad"$'\n'"$good" 'missing or ambiguous DMA drain receipt'
done
amd="$amd"$'\n'"$drain"$'\r'
check 1 "$amd" 'expected one verdict'
check 1 "$amd"$'\n[verdict] dma_ledger=65/4096' 'excessive retained grants'
amd="$amd"$'\n'"$good"
check 0 "$amd" 'PASS: AMD-Vi'
BOOT_RC=1 check 1 "$amd" 'kernel boot rc=1'
PATH="$d/bin:$PATH" check 1 "$amd" 'serial log not retained'
boot='[rust-kernel] legacy BIOS boot via Multiboot2 (high half: image at 0xffff800000100000)'
for runner in run-qemu-iommu.sh run-qemu-amd-iommu.sh; do
  rows=$good
  if [[ $runner == run-qemu-amd-iommu.sh ]]; then rows=$amd; fi
  check 0 "$boot"$'\r\n'"$rows" 'PASS:' --bios
  for bad in '' "${boot/ffff8000/00000000}" "$boot"$'\n'"$boot" "$boot FAILED"; do
    check 1 "$bad"$'\n'"$rows" 'expected one complete BIOS' --bios
  done
done
echo 'PASS: synthetic BIOS identity, VT-d ledger and Intel/AMD capture controls'
irq='[rust-kernel] NVMe irq_live=true polls=0 irq_cmds=12 irq_wakes=0 device_irqs=10'
printf '%s\r\n' "$irq" > "$d/irq"
python3 scripts/check-nvme-irq.py "$d/irq"
for ending in '' $'\r' $'\r\r\n'; do
  printf '%s%s' "$irq" "$ending" > "$d/irq"
  if python3 scripts/check-nvme-irq.py "$d/irq"; then exit 1; fi
done
for field in irq_cmds=12 irq_wakes=0 device_irqs=10; do
  printf '%s\n' "${irq/$field/${field%=*}=18446744073709551615}" > "$d/irq"
  python3 scripts/check-nvme-irq.py "$d/irq"
  printf '%s\n' "${irq/$field/${field%=*}=18446744073709551616}" > "$d/irq"
  if python3 scripts/check-nvme-irq.py "$d/irq"; then exit 1; fi
done
for bad in "$irq FAILED" "$irq"$'\n'"$irq" "diagnostic: $irq" "$irq"$'\n'"diagnostic: $irq" "${irq%10}0" \
           "${irq/irq_live=true/irq_live=false}" "${irq/polls=0/polls=1}" \
           "${irq/irq_cmds=12/irq_cmds=0}"; do
  printf '%s\n' "$bad" > "$d/irq"
  if python3 scripts/check-nvme-irq.py "$d/irq"; then exit 1; fi
done
echo 'PASS: synthetic NVMe interrupt receipt controls'
