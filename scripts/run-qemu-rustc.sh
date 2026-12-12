#!/usr/bin/env bash
# Boot the compiler acceptance suite in QEMU/KVM (2.5 GiB RAM, staged NVMe rootfs).
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
# Plain QEMU has no DMAR/IVRS: the kernel fails closed by default, so this
# dev/bench run opts out explicitly (DMA untranslated, NOT an isolation run).
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# RUSTC_QEMU_RUN_DIR isolates the rootfs, disk image, ESP and serial log so
# concurrent agents sharing target/ cannot clobber an in-flight run.
RUN_DIR="${RUSTC_QEMU_RUN_DIR:-$ROOT/target}"
mkdir -p "$RUN_DIR"
export RUSTC_ROOTFS_STAGE="${RUSTC_ROOTFS_STAGE:-$RUN_DIR/rustc-rootfs}"
export RUSTC_ROOTFS_ARCHIVE="${RUSTC_ROOTFS_ARCHIVE:-$RUN_DIR/rustc-rootfs.tar}"
"$ROOT/scripts/build-usertests.sh"
"$ROOT/scripts/build-rustc-rootfs.sh"

features=(); ram=6144M; disk=1G; wall=180
if [[ -n "${JCODE_INPUT_STAGE:-}" ]]; then
  features=(--features jcode-workload); ram=16G; disk=4G; wall=1800
fi
# The prebuilt-Jcode rootfs (~1.2 GB) exceeds the default 950 MiB tar/VFS cap.
[[ -n "${JCODE_PREBUILT:-}" && -z "${JCODE_INPUT_STAGE:-}" ]] &&
  { features=(--features jcode-workload); ram=16G; disk=3G; wall=600; }
[[ -n "${CLANG_PROBE:-}" ]] && features+=(--features syscall-trace)
# RK_COST=1: per-op HAL cost counters ([cost] lines, scripts/cost-run.sh).
[[ -n "${RK_COST:-}" ]] && features+=(--features cost)
# RK_LEASES=1: THREAD-SMP thread leases (scripts/run-qemu-smp4-leases.sh).
[[ -n "${RK_LEASES:-}" ]] && features+=(--features thread-leases)
# Match run-qemu.sh so FEATURES=hal/form-leaf tests the linked kernel here too.
[[ -n "${FEATURES:-}" ]] && features+=(--features "$FEATURES")
# RK_ACCEL: QEMU accelerator args (scripts/cost-run.sh uses TCG -icount for
# deterministic instruction counts).
read -r -a accel <<< "${RK_ACCEL:--enable-kvm -cpu host}"
rustup run stable cargo build "${features[@]}" --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$RUN_DIR/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"

NVME_IMG="$RUN_DIR/nvme-rustc.img"
truncate -s "$disk" "$NVME_IMG"
dd if="$RUSTC_ROOTFS_ARCHIVE" of="$NVME_IMG" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none

SERIAL_LOG=${RUSTC_QEMU_SERIAL_LOG:-$RUN_DIR/qemu-rustc.serial.log}
set +e
# Console-stall kill (600s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
"$STALL_RUN" "${QEMU_STALL_SECS:-600}" - \
timeout "${QEMU_TIMEOUT_SECONDS:-$wall}" qemu-system-x86_64 \
  -machine q35 "${accel[@]}" \
  -smp "${RUSTC_SMP:-2}" -m "$ram" ${RUSTC_QEMU_PREALLOC:+-mem-prealloc} \
  -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  ${RUSTC_QEMU_EXTRA:-} \
  -no-reboot 2>&1 | tee "$SERIAL_LOG"
rc=${PIPESTATUS[0]}
set -e
if [[ "$rc" -ne 33 ]]; then
  bash "$ROOT/scripts/diagnose-node-jit.sh" "$SERIAL_LOG" >&2
  echo "QEMU exited with code: $rc (serial: $SERIAL_LOG)" >&2
  [[ "$rc" -ne 0 ]] || exit 1
  exit "$rc"
fi
# Prebuilt diagnosis deliberately omits the vendor fixture. It must instead
# execute the staged worker; a generic compiler pass is not worker evidence.
mode_markers=()
guarded_builds=(build 20-cargo-test)
if [[ -z "${JCODE_PREBUILT:-}" ]]; then
  mode_markers+=('scripted acceptance 30-cargo-vendor-test passed')
  guarded_builds+=(30-cargo-vendor-test)
fi
# Normal worker boots must never start the verbose syscall tracer. Its output
# shares the UART with guest writes and can split an otherwise valid receipt.
if [[ -n ${JCODE_INPUT_STAGE:-}${JCODE_PREBUILT:-} && -z ${CLANG_PROBE:-} ]] &&
    grep -Fq '[jtrace]' "$SERIAL_LOG"; then
  echo 'Unexpected syscall trace in worker acceptance boot' >&2
  exit 1
fi
if [[ -n ${JCODE_INPUT_STAGE:-} ]]; then
  bash "$ROOT/scripts/check-jexec-receipts.sh" "$SERIAL_LOG" source "${JCODE_SMOKE_DESCENDANTS-0}"
elif [[ -n ${JCODE_PREBUILT:-} ]]; then
  bash "$ROOT/scripts/check-jexec-receipts.sh" "$SERIAL_LOG" prebuilt "${JCODE_SMOKE_DESCENDANTS-0}"
fi
bash "$ROOT/scripts/check-sandbox-receipts.sh" "$SERIAL_LOG"
for marker in "${mode_markers[@]}" \
  'SSE canary preserved across syscall + demand page fault!' \
  'fork acceptance: child write isolated and status reaped' \
  'spawn acceptance: Command::output cargo --version passed' \
  'linked std acceptance: compile + link + run + exact result passed' \
  'offline Cargo acceptance: path dependency + build.rs + executable + exact result passed' \
  'scripted acceptance 20-cargo-test passed' \
  'scripted acceptance 40-concurrency passed' \
  'scripted acceptance 35-cargo-proc-macro passed' \
  'scripted acceptance 36-cargo-tempfile passed' \
  'scripted acceptance 37-git-gc passed' \
  'scripted acceptance 42-realloc passed' \
  'scripted acceptance 44-timed-waits-linux passed' \
  'scripted acceptance 45-lld-wrap passed' \
  'scheduler acceptance: pingpong/hog/futex passed' \
  'K-d tickless idle: bsp_timer_irqs='; do
  if ! grep -Fq "$marker" "$SERIAL_LOG"; then
    echo "Missing mandatory acceptance marker: $marker" >&2
    exit 1
  fi
done
# Scheduler regression guard: a blocked task must switch away at once, not
# spin until the 4 ms tick. Spinning shows up as idle~ cycles and preempts.
# idle~ = sched_yield + futex calls that blocked (stats::guard_wait_cycles);
# short futex traffic between parallel leased threads is active work.
# The fixture `build` is the last one: Jcode acceptance first runs 10-minute
# Jcode builds also labeled `build`, whose tick preempts scale with length.
for w in "${guarded_builds[@]}"; do
  line=$(grep -F "[bench-summary] $w n=" "$SERIAL_LOG" | tail -n1)
  med=$(sed -E 's/.* med=([0-9]+).*/\1/' <<<"$line")
  idle=$(sed -E 's/.* idle~=([0-9]+).*/\1/' <<<"$line")
  pre=$(sed -nE 's/.* preempts=([0-9]+).*/\1/p' <<<"$line")
  # Preempt cap is a rate, not a count: 60 preempts on the standard build
  # (median ~0.86e9 cyc on the cloud runner) is ~69 per 1e9 cyc. Floor 60 keeps
  # short builds exactly as before; long builds (Jcode, ~1.5e12 cyc) scale.
  cap=60
  [[ -n "$med" ]] && (( med / 1000000 * 69 / 1000 > cap )) && cap=$(( med / 1000000 * 69 / 1000 ))
  if [[ -z "$med" || -z "$idle" ]] || (( idle * 20 > med )) || (( ${pre:-0} > cap )); then
    echo "Scheduler regression: $w idle~=$idle of $med cyc, preempts=${pre:-?} (cap $cap)" >&2
    exit 1
  fi
done
if [[ -n "${JCODE_INPUT_STAGE:-}" ]]; then
  grep -Fq 'Jcode acceptance: offline build and version smoke test passed' "$SERIAL_LOG"
  grep -Fq 'Jcode acceptance: exec-worker bash/git/rg tool workflow passed' "$SERIAL_LOG"
fi
echo "Compiler workload acceptance: PASS (serial: $SERIAL_LOG)"
