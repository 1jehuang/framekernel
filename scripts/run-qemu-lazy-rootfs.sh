#!/usr/bin/env bash
# Exercise the indexed path; a successful eager boot is not a pass.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
rev=$(git -C "$root" rev-parse --verify "${1:-HEAD}^{commit}")
dir=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/lazy-rootfs.XXXXXXXX")
printf 'revision=%s evidence=%s\n' "$rev" "$dir"
mkdir "$dir/source"
git -C "$root" archive "$rev" | tar -x -C "$dir/source"
cd "$dir/source"
unset CARGO_TARGET_DIR
mkdir -p target
log="$dir/guest.log"
RELEASE=1 FEATURES=lazy-rootfs IOMMU=1 RK_REQUIRE_IOMMU=1 SMP=2 \
    timeout 240 bash scripts/run-qemu.sh >"$log" 2>&1 || { tail -40 "$log"; exit 1; }
tr -d '\r' <"$log" | grep -aE '^\[rust-kernel\] M-lazy-1: rootfs lazy index [1-9][0-9]* entries .* resident 0 KiB$'
grep -aE '^\[rust-kernel\] M-lazy-1 ok: page_ins=[1-9][0-9]* bytes=[1-9][0-9]* cache_hits=[0-9]+ verify_fails=0 resident=' "$log"
grep -aF '[glibc-dyn] hello from REAL dynamically linked glibc ELF64 in Ring 3!' "$log"
cd "$dir"
printf '%s\n' "$rev" >REVISION
sha256sum REVISION source/target/esp/EFI/BOOT/BOOTX64.EFI source/target/dyn-rootfs.tar guest.log >SHA256SUMS
