# Four-CPU enrollment and first user entry

Clean source: `ef06a5a`. Replay: `scripts/run-qemu-smp4-entry.sh` (local QEMU/OVMF, default development DMA configuration). Exit status: 0.

```text
[rust-kernel] SMP bring-up ok: 4/4 CPUs online (BSP-only entry: 3 APs SYSCALL off, 0 refused)
[rust-kernel] P0.5 percpu: ids consistent=true resched IPI acked by 3/3 APs, ap_entry_allowed=false
[rust-kernel] P0.5 AP Ring 3: gate open, 3/3 APs armed, user ELF exited 42 on 3/3 APs (9 syscalls, 0 on wrong CPU)
[rust-kernel] P0 TLB shootdown ok: acked by 3 APs
3e9867d808d139bbd43a9d9db283087641a358624927f75911816ba4ee14d55f  target/esp/EFI/BOOT/BOOTX64.EFI
bbf907afd4c2ba07b3a4d2f277919c0c70b98ba86c60d3e0c237b5a093c38226  target/qemu-smp4-entry-serial.log
```

These checks exercised each secondary CPU on this boot. They do not establish all interleavings with a joining CPU, DMA isolation, or Nitro hardware behavior.
