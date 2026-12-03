#!/usr/bin/env bash
# Cloud-runner job: build the BIOS/metal kernel (RELEASE=1, like aws-metal) and
# symbolize kernel RIPs. Usage: addr2line-job.sh 0xffff8000001010b5 [...]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"$ROOT/scripts/build-usertests.sh" >/dev/null
RELEASE=${RELEASE:-1} BIOS_KERNEL_CMDLINE= "$ROOT/scripts/build-bios-img.sh" >/dev/null
ELF=$(ls "$ROOT"/target/bios/x86_64-unknown-none/{release,debug}/boot-bios 2>/dev/null | head -1 || true)
cp "$ELF" "${JOB_OUT:-/tmp}/boot-bios.elf"
for rip in "$@"; do
  off=$(( rip - 0xffff800000000000 ))
  for a in $rip $off; do
    printf '== %#x\n' "$a"
    addr2line -f -C -i -e "$ELF" "$(printf '%#x' "$a")" || true
    objdump -d --no-show-raw-insn -C --start-address=$((a-48)) --stop-address=$((a+16)) "$ELF" | tail -n +7 || true
  done
done
