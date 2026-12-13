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
printf '%s\n' "$ROWS"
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
printf '#!/bin/sh\n/usr/bin/tee "$@" || exit 1\nexit 1\n' > "$d/bin/tee"; chmod +x "$d/bin/tee"
export AMD_IOMMU_MODE=amd AMD_IOMMU_LOG="$d/amd.serial"
drain='[rust-kernel] DMA drain: user and device claims refused at counts 2 and 1'
boot='[rust-kernel] legacy BIOS boot via Multiboot2 (high half: image at 0xffff800000100000)'
for runner in run-qemu-iommu.sh run-qemu-amd-iommu.sh; do
  backend=VT-d other=AMD-Vi nvme=00:03.0 suffix='' faults=1
  unit='[rust-kernel] IOMMU: VT-d unit 0 at 0xfed90000 translating (4-level, include_all=false, 1 fault regs)'
  if [[ $runner == run-qemu-amd-iommu.sh ]]; then
    backend=AMD-Vi other=VT-d nvme=00:04.0 suffix=' (AMD-Vi)' faults=255
    unit='[rust-kernel] IOMMU: AMD-Vi unit at 0xfed80000 lacks interrupt remapping (no IVRS IOAPIC entry); device interrupts NOT isolated
[rust-kernel] IOMMU: AMD-Vi unit 0 at 0xfed80000 translating (4-level, devtab 2 pages, select_all=false)'
  fi
  pci="[pci] $nvme 1b36:0010 class 010802 bar0=0xfebd4000"
  nic="[rust-kernel] IOMMU: attached 00:02.0 to domain 1$suffix"
  disk="[rust-kernel] IOMMU: attached $nvme to domain 2$suffix"
  fault="[rust-kernel] IOMMU ok: $backend blocked NVMe DMA to unmapped frame ($faults fault(s) recorded)"
  verdict="[verdict] iommu=$backend attached=2 dma_ledger=64/4096 nvme_ok=1 nvme_disabled=0"
  printf -v prefix '%s\r\n' "$pci" "$unit" "$nic" "$disk" "$fault" \
    '[rust-kernel] P0 DMA pin: deferred free until last IOMMU revocation passed'
  if [[ $backend == AMD-Vi ]]; then
    for bad in '' "$drain FAILED" "$drain"$'\n'"$drain"; do
      check 1 "$prefix$bad"$'\n'"$verdict" 'missing or ambiguous DMA drain receipt'
    done
  fi
  prefix+="$drain"$'\r\n'
  rows="$prefix$verdict"
  check 0 "$rows" 'PASS:'
  inconsistent='FAIL: inconsistent IOMMU receipt'
  for field in "iommu=$backend" attached=2 nvme_ok=1 nvme_disabled=0; do
    check 1 "${rows/$field/}" "$inconsistent"
    check 1 "$rows $field" "$inconsistent"
  done
  wrong_disk=${disk%"$suffix"}
  if [[ -z $suffix ]]; then wrong_disk+=' (AMD-Vi)'; fi
  for bad in "${rows/iommu=$backend/iommu=$other}" "${rows/attached=2/attached=1}" \
             "${rows/nvme_ok=1/nvme_ok=0}" "${rows/nvme_disabled=0/nvme_disabled=1}" \
             "${rows/"$pci"/}" "$pci"$'\n'"$rows" "diagnostic: $rows" \
             "${rows/"$pci"/"${pci/$nvme/00:05.0}"}" \
             "${rows/"$disk"/}" "$rows"$'\n'"$disk" "${rows/"$disk"/"$wrong_disk"}" \
             "${rows/attached $nvme/attached 00:02.0}" "${rows/domain 2/domain 1}" \
             "${rows/domain 2/domain 0}" "${rows/domain 2/domain 65536}" \
             "${rows/"$fault"/}" "$rows"$'\n'"$fault" "${rows/"$fault"/"$fault FAILED"}" \
             "${rows/ok: $backend/ok: $other}" "${rows/($faults fault/(0 fault}" \
             "${rows/($faults fault/(18446744073709551616 fault}" \
             "${prefix/"$fault"/}$verdict"$'\n'"$fault"; do
    check 1 "$bad" "$inconsistent"
  done
  for n in 0/1 0/18446744073709551615; do check 0 "${rows/64\/4096/$n}" "$n"; done
  for n in 0/18446744073709551616 18446744073709551616/1 0/100000000000000000000 0/0 01/4096 3/64junk; do
    check 1 "${prefix}[verdict] dma_ledger=$n" 'malformed DMA ledger'
  done
  for n in 65/4096 2/1; do check 1 "${prefix}[verdict] dma_ledger=$n" 'excessive retained grants'; done
  for bad in '' "$good dma_ledger=1/4096" "$good"$'\n'"$good"; do check 1 "$prefix$bad" 'expected one verdict'; done
  BOOT_RC=1 check 1 "$rows" 'kernel boot rc=1'
  PATH="$d/bin:$PATH" check 1 "$rows" 'serial log not retained'
  check 0 "$boot"$'\r\n'"$rows" 'PASS:' --bios
  for bad in '' "${boot/ffff8000/00000000}" "$boot"$'\n'"$boot" "$boot FAILED"; do
    check 1 "$bad"$'\n'"$rows" 'expected one complete BIOS' --bios
  done
done
echo 'PASS: synthetic BIOS identity, DMA ledger and Intel/AMD IOMMU receipt controls'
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
