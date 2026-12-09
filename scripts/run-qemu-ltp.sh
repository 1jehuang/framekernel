#!/usr/bin/env bash
# Linux syscall conformance gate: boot the kernel in QEMU/KVM with the staged
# rootfs plus crates/usertest/ltp_conform.c (an LTP-style static test set for
# the Jcode + justrust hot paths), run it as scripted acceptance 05-ltp, and
# print a pass/fail table. Expected failures: scripts/ltp-expected-failures.txt.
# Exit 0 iff the suite ran to completion with no unexpected FAIL.
# Run it on the cloud runner: scripts/cloud-qemu.sh --dirty scripts/run-qemu-ltp.sh
set -euo pipefail
# Positional case names select a strict focused run. With none, keep the full suite.
for case_name in "$@"; do
  [[ $case_name =~ ^[a-zA-Z0-9_]+$ ]] || { echo 'invalid LTP case name' >&2; exit 2; }
done
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
RUN_DIR="${LTP_QEMU_RUN_DIR:-$ROOT/target/ltp-qemu}"
mkdir -p "$RUN_DIR"
export RUSTC_ROOTFS_STAGE="$RUN_DIR/rootfs"
export RUSTC_ROOTFS_ARCHIVE="$RUN_DIR/rootfs.tar"
XFAIL="$ROOT/scripts/ltp-expected-failures.txt"

"$ROOT/scripts/build-usertests.sh"
"$ROOT/scripts/build-rustc-rootfs.sh"
# Static (no ld.so, no shared libs): failures isolate to the syscall layer.
gcc -O2 -Wall -Werror -Wno-stringop-overflow -Wno-array-bounds -Wno-nonnull -static \
  "$ROOT/crates/usertest/ltp_conform.c" -o "$RUSTC_ROOTFS_STAGE/bin/ltp_conform"
cp "$XFAIL" "$RUSTC_ROOTFS_STAGE/workspace/ltp-xfail"
policy=/workspace/ltp-xfail
verdict_args=("$@")
if (( $# )); then
  policy=/dev/null
else
  "$RUSTC_ROOTFS_STAGE/bin/ltp_conform" --list-cases > "$RUN_DIR/cases.txt"
  verdict_args=(--inventory "$RUN_DIR/cases.txt")
fi
printf '%s\n' /workspace /bin/ltp_conform "$policy" "$@" \
  > "$RUSTC_ROOTFS_STAGE/workspace/acceptance.d/05-ltp.run"
# Isolate the gate from unrelated boot acceptance: drop the optional fixture
# binaries lib.rs runs only when present, and every other scripted workload.
# LTP_FULL_BOOT=1 keeps them (the full rootfs, as run-qemu-rustc.sh boots).
if [[ -z "${LTP_FULL_BOOT:-}" ]]; then
  for b in fork_private vfork_accept xstate_accept xstate_fresh exec_nopie syscall_accept \
           memcg_accept sched_probe spawn_probe curl; do
    rm -f "$RUSTC_ROOTFS_STAGE/bin/$b"
  done
  find "$RUSTC_ROOTFS_STAGE/workspace/acceptance.d" -type f ! -name '05-ltp.run' -delete
fi
tar --format=ustar -C "$RUSTC_ROOTFS_STAGE" -cf "$RUSTC_ROOTFS_ARCHIVE" bin lib64 usr workspace

# RK_COST=1 / RK_ACCEL: see run-qemu-rustc.sh and scripts/cost-run.sh.
rustup run stable cargo build ${RK_COST:+--features cost} --release -p boot-uefi --target x86_64-unknown-uefi
read -r -a accel <<< "${RK_ACCEL:--enable-kvm -cpu host}"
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
  -machine q35 "${accel[@]}" -smp "${LTP_SMP:-2}" -m 6144M \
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

TABLE="$RUN_DIR/ltp-table.txt"
grep -a '^LTP ' "$SERIAL_LOG" | tr -d '\r' > "$TABLE" || true
[[ -n "${JOB_OUT:-}" ]] && cp "$TABLE" "$SERIAL_LOG" "$JOB_OUT/" 2>/dev/null || true
echo '== LTP conformance table (case, result, detail) =='
grep -v '^LTP summary' "$TABLE" | sed 's/^LTP //' || true
summary=$(grep '^LTP summary' "$TABLE" || true)
if [[ -z "$summary" ]]; then
  echo "LTP gate: suite did not complete (no summary line)" >&2
  grep -a -E 'panic|PANIC|scripted workload' "$SERIAL_LOG" | tail -5 >&2 || true
  exit 1
fi
echo "$summary"
python3 "$ROOT/scripts/check-ltp-result.py" "$rc" "$TABLE" "${verdict_args[@]}" || {
  echo "LTP gate: failed guest exit or inconsistent conformance table" >&2
  exit 1
}
fail=$(sed -E 's/.* fail=([0-9]+).*/\1/' <<<"$summary")
xpass=$(sed -E 's/.* xpass=([0-9]+).*/\1/' <<<"$summary")
(( xpass == 0 )) || echo "note: $xpass XPASS case(s): remove them from $XFAIL"
if (( fail > 0 )); then echo "LTP gate: FAIL ($fail unexpected)" >&2; exit 1; fi
echo "LTP gate: PASS"
