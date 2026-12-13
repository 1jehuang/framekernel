#!/usr/bin/env bash
# RSS-scaled fork bench: boots with only fork_rss (64 MB, 512 MB, 2048 MB RSS).
# rootfs plus crates/usertest/ltp_conform.c (an LTP-style static test set for
# the Jcode + justrust hot paths), run it as scripted acceptance 05-ltp, and
# print a pass/fail table. Expected failures: scripts/ltp-expected-failures.txt.
# Exit 0 iff the suite ran to completion with no unexpected FAIL.
# Run it on the cloud runner: scripts/cloud-qemu.sh --dirty scripts/run-qemu-ltp.sh
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUN_DIR="${LTP_QEMU_RUN_DIR:-$ROOT/target/forkrss-qemu}"
mkdir -p "$RUN_DIR"
export RUSTC_ROOTFS_STAGE="$RUN_DIR/rootfs"
export RUSTC_ROOTFS_ARCHIVE="$RUN_DIR/rootfs.tar"
XFAIL="$ROOT/scripts/ltp-expected-failures.txt"
# Effective n goes to fork_rss as argv "n=<runs>" (binary default 15).
FORKRSS_N="${FORKRSS_N:-15}" FORKRSS_SIZES="${FORKRSS_SIZES:-64 512 2048}"
[[ "$FORKRSS_N" =~ ^[0-9]+$ ]] && (( FORKRSS_N >= 1 && FORKRSS_N <= 1000 )) || { echo "[forkrss-qemu] FORKRSS_N=$FORKRSS_N out of range 1..1000" >&2; exit 2; }
echo "[forkrss-qemu] effective n=$FORKRSS_N sizes=$FORKRSS_SIZES"

"$ROOT/scripts/build-usertests.sh"
"$ROOT/scripts/build-rustc-rootfs.sh"
# Static (no ld.so, no shared libs): failures isolate to the syscall layer.
gcc -O2 -Wall -Werror -Wno-stringop-overflow -Wno-array-bounds -Wno-nonnull -static \
  "$ROOT/crates/usertest/fork_rss.c" -o "$RUSTC_ROOTFS_STAGE/bin/fork_rss"

# FORKRSS_N=<runs> overrides the per-size sample count (default 15).
printf '%s\n' /workspace /bin/fork_rss "n=$FORKRSS_N" $FORKRSS_SIZES \
  > "$RUSTC_ROOTFS_STAGE/workspace/acceptance.d/05-forkrss.run"
# Isolate the gate from unrelated boot acceptance: drop the optional fixture
# binaries lib.rs runs only when present, and every other scripted workload.
# LTP_FULL_BOOT=1 keeps them (the full rootfs, as run-qemu-rustc.sh boots).
if [[ -z "${LTP_FULL_BOOT:-}" ]]; then
  for b in fork_private vfork_accept xstate_accept xstate_fresh exec_nopie syscall_accept \
           memcg_accept sched_probe spawn_probe curl; do
    rm -f "$RUSTC_ROOTFS_STAGE/bin/$b"
  done
  find "$RUSTC_ROOTFS_STAGE/workspace/acceptance.d" -type f ! -name '05-forkrss.run' -delete
fi
tar --format=ustar -C "$RUSTC_ROOTFS_STAGE" -cf "$RUSTC_ROOTFS_ARCHIVE" bin lib64 usr workspace

rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$RUN_DIR/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"
OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
NVME_IMG="$RUN_DIR/nvme.img"
rm -f "$NVME_IMG"; truncate -s 1G "$NVME_IMG"
dd if="$RUSTC_ROOTFS_ARCHIVE" of="$NVME_IMG" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none

SERIAL_LOG="$RUN_DIR/serial.log"
set +e
# Console-stall kill (180s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
: > "$SERIAL_LOG"
"$STALL_RUN" "${QEMU_STALL_SECS:-180}" "$SERIAL_LOG" \
timeout "${QEMU_TIMEOUT_SECONDS:-300}" qemu-system-x86_64 \
  -machine q35 -enable-kvm -cpu host -smp 2 -m 6144M \
  -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -no-reboot
rc=$?
set -e
echo "QEMU exit $rc (serial: $SERIAL_LOG)"
bash "$ROOT/scripts/qemu-guest-verdict.sh" "$rc"

{ grep -a '^FORKRSS' "$SERIAL_LOG" || true; } | tr -d '\r' | tee "$RUN_DIR/forkrss.txt"
[[ -n "${JOB_OUT:-}" ]] && cp "$RUN_DIR/forkrss.txt" "$SERIAL_LOG" "$JOB_OUT/" 2>/dev/null || true
grep -a -E 'panic|PANIC|scripted workload|FORKRSS' "$SERIAL_LOG" | tail -8 || true
# Validate each requested sample and summary, not an arbitrary line count.
python3 - "$RUN_DIR/forkrss.txt" "$FORKRSS_N" "$FORKRSS_SIZES" <<'PYTHON'
import re, sys
from pathlib import Path
path, runs, sizes = sys.argv[1:]
rows = iter(Path(path).read_text().splitlines())
def require(pattern):
    row = next(rows, None)
    if row is None or not re.fullmatch(pattern, row):
        raise SystemExit(f"forkrss: expected {pattern}, got {row!r}")
if not sizes.split():
    raise SystemExit("forkrss: missing sizes")
for mb in map(int, sizes.split()):
    for i in range(int(runs)):
        require(rf"FORKRSS_S mb={mb} i={i} fork_us=[0-9]+ rt_us=[0-9]+")
    require(rf"FORKRSS mb={mb} fork_us=[0-9]+ rt_us=[0-9]+ fails=0 n={int(runs)}")
if next(rows, None) is not None:
    raise SystemExit("forkrss: unexpected extra receipt")
PYTHON
