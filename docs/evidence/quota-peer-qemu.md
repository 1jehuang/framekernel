# Local guest peer reads with a full workspace

`scripts/run-qemu-quota-peer.sh` copies a prebuilt plain-QEMU UEFI image into a private directory, then boots two vCPUs with KVM, 1 GiB of guest memory and a private NVMe rootfs. Set `PEER_EFI` to select the EFI (built with `RK_REQUIRE_IOMMU=0`). The program uses the existing `/bin/snap_xboot` single-fixture launcher, not the cross-boot test's executable or disk. No remote resources are used.

The parent freezes once, thaws an isolated reader and reaps it. It then fills its 16 MiB CoW delta-byte allowance, observes zero free blocks and ENOSPC on a one-byte extension, and holds the allocation until the second reader exits. The same checks still pass after reaping. Both readers are restored from the same handle and report 4,096 free blocks in their own workspace. Guest-local PIDs are restored too, so identify requests by `(phase, id)` and use the parent's wait result to distinguish the children.

| Phase | Validated reads | Validated bytes | Failures | Reads inside quota hold | Median pread | Max pread |
|---|---:|---:|---:|---:|---:|---:|
| Isolated | 32 | 131,072 | 0 | 0 | 3,022.5 ns | 5,157 ns |
| Held quota | 32 | 131,072 | 0 | 32 | 2,918 ns | 4,490 ns |

Replay the checked guest records with `python3 scripts/report-quota-peer.py docs/evidence/quota-peer-qemu.txt`. EFI SHA-256: `884f92e027ea2cb19b50f010cd1cdb50bc3167bbfab29d1fefb249699bd00b53`. These two ordered batches measure guest `pread` on a staged file with byte validation outside the timer. This is overlap with a held quota, not sustained competing I/O, a Jcode tool RPC, a cancellation test, a Nitro benchmark, or production SLO evidence.
