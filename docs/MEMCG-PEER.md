# Independent tenant progress after an OOM reap

Run `scripts/run-qemu-memcg-peer.sh` locally (KVM, OVMF, one vCPU). It builds an opt-in EFI fixture and prints the directory containing the full serial log. No cloud account is used.

In the measured boot, tenant 2 (domain 1) reached its 64 MiB firmware limit. Its child died with wait status `0x9`; its parent reaped the child and reused 32 MiB. **The parent is not the independent peer.** Domain 2 held one charged frame throughout this interval: the kernel checked that usage (1 frame), ceiling (4096 frames), and OOM kills (0) matched at both endpoints. Only domain 1's kill counter increased, by one.

Next, tenant 3 (domain 2) dirtied and read back 1,024 anonymous pages. Its `memory.current` in bytes went from 1,241,088 to 5,443,584, then to 1,249,280 after `munmap`: all 4 MiB of data pages were released, with 8 KiB of other charged memory above baseline. Domain 1's usage, ceiling and kill count did not change across this launch. The boot passed (QEMU debug exit 33).

This is a **post-reap progress** measurement. The fixture explicitly selects the BSP charge domain, holds a kernel-allocated charged frame for the peer, and launches distinct Ring 3 sessions sequentially. It does not demonstrate a simultaneously runnable peer, scheduler domain propagation across CPUs, uninterrupted service during victim faults, or bare-metal behavior.
