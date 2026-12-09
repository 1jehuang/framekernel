#!/usr/bin/env bash
# Replay the archived scope worksheet, not a release or hardware admission gate.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: check-abbc8fc-receipts.sh RECEIPT_DIR' >&2; exit 2; }
scripts=$(cd "$(dirname "$0")" && pwd)
cd -- "$1"
sha256sum --check --strict <<'HASHES'
2b0cd68108ac996bec560116906d57b63317bb39f4d2a5726259df01f7585da2  esp/EFI/BOOT/BOOTX64.EFI
e3b74c8d29b7dcb7cba3bf972867037a106ec75be71a94a59d0d2ffeec1a4706  intel.serial
f79bc4b58f95aeca4bc89c3cbe1480546b823dad3a01af16310a15f640fe01d9  amd.serial
HASHES
for log in intel.serial amd.serial; do
    python3 "$scripts/check-nvme-irq.py" "$log"
    python3 "$scripts/check-dma-ledger.py" "$log"
done
printf '%s\n' 'Historical receipt replay passed. DO NOT PROMOTE the abbc8fc EFI: it failed the runtime SMAP check.'
