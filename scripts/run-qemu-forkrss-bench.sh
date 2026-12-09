#!/usr/bin/env bash
# Cloud-runner check of the 4-way fork-RSS workload (FORKRSS_BENCH=1): builds
# the rootfs exactly as build-4way-inputs-job.sh forkrss does, boots rk in QEMU
# with ONLY the 72-forkrss spec, then runs the SAME staged static binary with
# the SAME argv natively (Linux row, tagged like aws-linux-baseline.sh) and
# through rk-bench-runner's .raw path when a user+mount namespace is available.
# QEMU/runner numbers are correctness only; metal numbers come from c8a-combined.
# usage: scripts/cloud-qemu.sh --dirty scripts/run-qemu-forkrss-bench.sh
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}" FORKRSS_BENCH=1
RUN_DIR="$ROOT/target/forkrss-bench"; mkdir -p "$RUN_DIR"
export RUSTC_ROOTFS_STAGE="$RUN_DIR/rootfs" RUSTC_ROOTFS_ARCHIVE="$RUN_DIR/rootfs.tar"
"$ROOT/scripts/build-usertests.sh" >/dev/null
"$ROOT/scripts/build-rustc-rootfs.sh" >/dev/null
S="$RUSTC_ROOTFS_STAGE"; SPEC="$S/workspace/acceptance.d/72-forkrss.run"
[[ -f "$SPEC" && -f "${SPEC%.run}.once" && -f "${SPEC%.run}.raw" ]] || { echo "forkrss spec not staged" >&2; exit 1; }
echo "spec: $(tr '\n' ' ' < "$SPEC")  sha=$(sha256sum "$S/bin/fork_rss_bench" | cut -c1-16)"
mapfile -t ARGV < <(tail -n +2 "$SPEC")
LOG="$RUN_DIR/linux.log"; : > "$LOG"
# Linux row: same binary + argv, CPU-pinned like the AL2023 baseline.
taskset -c 1 "$S${ARGV[0]}" "${ARGV[@]:1}" | sed 's/^/[linux-bench] /' | tee -a "$LOG"
# Runner .raw path (needs /workspace.pristine: user+mount ns chroot).
rustc --edition 2021 -O -o "$RUN_DIR/rk-bench-runner" "$ROOT/scripts/baseline-runner/main.rs"
if unshare -rm true 2>/dev/null; then
  R="$RUN_DIR/rroot"; rm -rf "$R"; mkdir -p "$R"/{workspace,workspace.pristine,bin,proc}
  cp -a "$S/workspace/." "$R/workspace.pristine/"; cp "$S/bin/fork_rss_bench" "$R/bin/"
  cp "$RUN_DIR/rk-bench-runner" "$R/bin/"
  # Only the forkrss spec (the fixed rustc workloads fail fast without the toolchain).
  find "$R/workspace.pristine/acceptance.d" -type f ! -name '72-forkrss.*' -delete
  unshare -rm --root="$R" /bin/rk-bench-runner runner-check 0 2>&1 | grep -a 'FORKRSS\|raw_' | tee "$RUN_DIR/runner.log" || true
  grep -q 'raw_72-forkrss rc=0' "$RUN_DIR/runner.log" || { echo "runner .raw path failed" >&2; exit 1; }
else
  echo "runner .raw path: no user namespaces here, skipped"
fi
# rk row: only the forkrss spec, as run-qemu-forkrss.sh isolates its gate.
for b in fork_private vfork_accept xstate_accept xstate_fresh exec_nopie syscall_accept \
         memcg_accept sched_probe spawn_probe curl; do rm -f "$S/bin/$b"; done
find "$S/workspace/acceptance.d" -type f ! -name '72-forkrss.*' -delete
tar --format=ustar -C "$S" -cf "$RUSTC_ROOTFS_ARCHIVE" bin lib64 usr workspace
rustup run stable cargo build -q --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$RUN_DIR/esp"; mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"
OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"; [[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
NVME_IMG="$RUN_DIR/nvme.img"; rm -f "$NVME_IMG"; truncate -s 1G "$NVME_IMG"
dd if="$RUSTC_ROOTFS_ARCHIVE" of="$NVME_IMG" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
SERIAL="$RUN_DIR/serial.log"
set +e
# Console-stall kill (300s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
: > "$SERIAL"
"$STALL_RUN" "${QEMU_STALL_SECS:-300}" "$SERIAL" \
timeout "${QEMU_TIMEOUT_SECONDS:-600}" qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 2 -m 6144M \
  -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
rc=$?
echo "QEMU exit $rc"
set -e
bash "$ROOT/scripts/qemu-guest-verdict.sh" "$rc"
[[ -n "${JOB_OUT:-}" ]] && cp "$SERIAL" "$LOG" "$JOB_OUT/" 2>/dev/null
python3 "$ROOT/scripts/forkrss-table.py" "$SERIAL" "$LOG"
# Workload check: every size reported with n=30 (fails=K is a result, not a
# harness failure: it is counted and shown in the table).
n=$(grep -a 'FORKRSS' "$SERIAL" | grep -c 'fails=[0-9]* n=30')
[[ $n -ge 3 ]] || { grep -a -E 'panic|PANIC|scripted|FORKRSS' "$SERIAL" | tail -8; echo "rk forkrss incomplete ($n/3)" >&2; exit 1; }
echo "forkrss-bench: PASS"
