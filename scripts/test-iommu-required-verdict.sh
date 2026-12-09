#!/usr/bin/env bash
# Exercise the real acceptance script with scripted serial and runner status.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
mkdir "$d/scripts"
cp "$here/run-qemu-iommu-required.sh" "$d/scripts/"
printf '%s\n' '#!/usr/bin/env bash' 'printf "%s\n" "$SERIAL"' 'exit "$CODE"' > "$d/scripts/run-qemu.sh"
chmod +x "$d/scripts/run-qemu.sh"
refusal='IOMMU: no DMAR/IVRS on this host (fail-closed; opt out only with RK_REQUIRE_IOMMU=0); refusing bus mastering'
panic='[rust-kernel] PANIC: panicked at fixture:1:'
check() {
    local rc=0
    SERIAL="$3" CODE="$2" bash "$d/scripts/run-qemu-iommu-required.sh" >"$d/log" 2>&1 || rc=$?
    if [[ $rc != "$1" ]]; then cat "$d/log" >&2; return 1; fi
}
check 0 35 "$panic"$'\n'"e1000 init failed: $refusal"
check 1 35 "$refusal"$'\n'"$panic"$'\nunrelated panic'
check 1 117 "$panic"$'\n'"e1000 init failed: $refusal"
check 1 0 "$refusal"
check 0 0 "$refusal"$'\n[verdict] nvme_ok=0 nvme_disabled=1'
check 1 0 "$refusal"$'\nDMA untranslated\n[verdict] nvme_ok=0 nvme_disabled=1'
for fields in 'nvme_ok=1 nvme_disabled=1' 'nvme_ok=0 nvme_disabled=0' \
              'nvme_ok=00 nvme_disabled=1' 'nvme_ok=0 nvme_ok=1 nvme_disabled=1' \
              'nvme_ok=0' 'nvme_disabled=1'; do
    check 1 0 "$refusal"$'\n[verdict] '"$fields"
done
check 1 0 "$refusal"$'\n[verdict] nvme_ok=1 nvme_disabled=0\n[verdict] nvme_ok=0 nvme_disabled=1'
check 0 0 "$refusal"$'\r\n[verdict] nvme_ok=0 nvme_disabled=2\r'
# Even apparently complete serial is not evidence if the recorder failed.
mkdir "$d/bin"
printf '%s\n' '#!/bin/sh' '/usr/bin/tee "$@" || exit 1' 'exit 1' > "$d/bin/tee"
chmod +x "$d/bin/tee"
PATH="$d/bin:$PATH" check 1 35 "$panic"$'\n'"e1000 init failed: $refusal"
grep -Fxq 'FAIL: serial log not retained' "$d/log"
PATH="$d/bin:$PATH" check 1 0 "$refusal"$'\n[verdict] nvme_ok=0 nvme_disabled=1'
grep -Fxq 'FAIL: serial log not retained' "$d/log"
