#!/usr/bin/env bash
# Shared helpers for scripts/run-qemu-syz.sh and scripts/diff-linux.sh (source
# this file). A "suite" is a directory of static test binaries that
# crates/usertest/syz_driver.c runs one by one; the same suite boots on
# rust-kernel (rootfs tar on NVMe, scripted acceptance 06-syz) and on a
# reference Linux guest (initramfs, syz_driver as PID 1). Both emit the same
# `SYZ ...` record on the serial console.

SYZ_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

syz_build_driver() { # <out>
  gcc -O2 -Wall -Werror -static "$SYZ_ROOT/crates/usertest/syz_driver.c" -o "$1"
}

# The static conformance programs every diff run includes.
syz_add_static_tests() { # <suite-bindir>
  gcc -O2 -w -static "$SYZ_ROOT/crates/usertest/ltp_conform.c" -o "$1/ltp_conform" -lpthread
  gcc -O2 -w -static "$SYZ_ROOT/crates/usertest/syscall_accept.c" -o "$1/syscall_accept" -lpthread
}

# boot_rk <suite-bindir> <run-dir> <serial-log> [timeout-secs-per-prog]
boot_rk() {
  local suite=$1 run=$2 log=$3 tmo=${4:-10}
  mkdir -p "$run"
  export RUSTC_ROOTFS_STAGE="$run/rootfs" RUSTC_ROOTFS_ARCHIVE="$run/rootfs.tar"
  export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
  "$SYZ_ROOT/scripts/build-usertests.sh" >/dev/null
  "$SYZ_ROOT/scripts/build-rustc-rootfs.sh" >/dev/null
  local st=$RUSTC_ROOTFS_STAGE
  for b in fork_private vfork_accept xstate_accept xstate_fresh exec_nopie syscall_accept \
           memcg_accept sched_probe spawn_probe curl; do rm -f "$st/bin/$b"; done
  find "$st/workspace/acceptance.d" -type f -delete
  mkdir -p "$st/workspace/suite"
  cp -r "$suite" "$st/workspace/suite/bin"
  syz_build_driver "$st/bin/syz_driver"
  printf '%s\n' /workspace /bin/syz_driver /workspace/suite/bin /workspace/scratch "$tmo" \
    > "$st/workspace/acceptance.d/06-syz.run"
  tar --format=ustar -C "$st" -cf "$RUSTC_ROOTFS_ARCHIVE" bin lib64 usr workspace
  # RK_FEATURES (e.g. uaccess-ledger) builds an audit kernel for the campaign.
  rustup run stable cargo build -q --release -p boot-uefi --target x86_64-unknown-uefi ${RK_FEATURES:+--features "$RK_FEATURES"}
  local esp="$run/esp"; mkdir -p "$esp/EFI/BOOT"
  cp "$SYZ_ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$esp/EFI/BOOT/BOOTX64.EFI"
  local ovmf=/usr/share/edk2/x64/OVMF_CODE.4m.fd
  [[ -f $ovmf ]] || ovmf=/usr/share/ovmf/x64/OVMF_CODE.4m.fd
  local nvme="$run/nvme.img"; rm -f "$nvme"; truncate -s 2G "$nvme"
  dd if="$RUSTC_ROOTFS_ARCHIVE" of="$nvme" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
  local n; n=$(ls "$suite" | wc -l)
  set +e
  timeout "${SYZ_QEMU_TIMEOUT:-$((300 + n * (tmo + 2)))}" qemu-system-x86_64 \
    -machine q35 -enable-kvm -cpu host -smp 2 -m 6144M \
    -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$ovmf" \
    -drive format=raw,file=fat:rw:"$esp" \
    -drive file="$nvme",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot > "$log" 2>&1
  local rc=$?
  set -e
  echo "boot_rk: QEMU exit $rc" >&2
  return 0
}

# boot_linux <suite-bindir> <run-dir> <serial-log> [timeout-secs-per-prog]
# Reference guest: the distro kernel (pacman `linux` in the runner image) with
# an initramfs holding only the suite + driver, so results depend on the
# kernel alone.
boot_linux() {
  local suite=$1 run=$2 log=$3 tmo=${4:-10}
  local k
  k=$(ls /usr/lib/modules/*/vmlinuz 2>/dev/null | head -1 || true)
  if [[ -z $k ]] || ! command -v cpio >/dev/null; then
    sudo -n pacman -Sy --noconfirm --needed linux cpio >/dev/null 2>&1 || true
    k=$(ls /usr/lib/modules/*/vmlinuz 2>/dev/null | head -1 || true)
    [[ -n $k ]] || { echo "boot_linux: cannot install a Linux kernel" >&2; return 1; }
  fi
  echo "boot_linux: reference kernel $k" >&2
  local ir="$run/initramfs"; rm -rf "$ir"; mkdir -p "$ir/workspace/suite" "$ir/bin"
  cp -r "$suite" "$ir/workspace/suite/bin"
  syz_build_driver "$ir/syz_driver"
  (cd "$ir" && find . | cpio -o -H newc --quiet) > "$run/initramfs.cpio"
  local n; n=$(ls "$suite" | wc -l)
  set +e
  timeout "${SYZ_QEMU_TIMEOUT:-$((120 + n * (tmo + 2)))}" qemu-system-x86_64 \
    -machine q35 -enable-kvm -cpu host -smp 2 -m 6144M -nographic -serial stdio -monitor none \
    -kernel "$k" -initrd "$run/initramfs.cpio" \
    -append "console=ttyS0 quiet panic=-1 rdinit=/syz_driver -- /workspace/suite/bin /workspace/scratch $tmo" \
    -no-reboot > "$log" 2>&1
  local rc=$?
  set -e
  echo "boot_linux: QEMU exit $rc" >&2
  return 0
}

# Kernel-level failure in a rust-kernel serial log (panic, fault, hang).
syz_rk_crash() { # <log>
  grep -a -m5 -E 'panicked at|PANIC|KERNEL PANIC|double fault|#GP in kernel|kernel page fault' "$1" || true
}
