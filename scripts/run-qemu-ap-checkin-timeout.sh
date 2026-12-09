#!/usr/bin/env bash
# Suppress both startup IPIs in a disposable tree. The BSP must stop boot.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ap-timeout.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
printf 'AP check-in timeout clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/smp.rs')
s = p.read_text()
sipi = 'crate::lapic::send_ipi(lapic_base, apic_id as u32, 0x0000_4600 | SIPI_VECTOR);'
assert s.count(sipi) == 2
p.write_text(s.replace(sipi, 'core::hint::spin_loop();'))
PY
unset CARGO_TARGET_DIR
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
rc=0
SMP=4 CARGO_NET_OFFLINE=true timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || rc=$?
if [[ $rc != 35 ]] || ! grep -aF 'did not check in; stopping before mailbox reuse' target/serial.log; then
    cat target/serial.log >&2
    exit 1
fi
