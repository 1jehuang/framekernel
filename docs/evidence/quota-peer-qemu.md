# Local guest peer reads with a full workspace

### Revision-pinned quota cleanup replay

`PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-quota-peer-revision.sh 9c5b2c3` builds the EFI and guest test from the same tracked source. Without `PEER_WORKER_BIN` it runs the plain reader instead. To supply a prebuilt EFI, use the direct runner below; it now requires `PEER_EFI` explicitly.

In the pinned worker boot, the parent filled its 4 GiB logical quota. Truncating the file to zero and closing it restored 1,048,576 blocks of 4,096 bytes. A second file consumed that allowance; unlinking it after close restored the same count. For a file unlinked while two independently opened descriptors still existed, the charge survived the first close. A newly created file at the same pathname was empty and could not write one byte until the final old descriptor closed. The write and readback then succeeded. These checks cover logical workspace accounting, not physical block reclamation.

`quota-cleanup-9c5b2c3.txt` retains the ordered workload and cleanup lines (CRLF normalized). Replay the 64 worker replies with `python3 scripts/report-worker-peer.py docs/evidence/quota-cleanup-9c5b2c3.txt 32 isolated-first`. This reporter validates the RPC records; the guest fixture itself makes the cleanup assertions before printing `PEER-PASS`.

| Input or output | SHA-256 |
|---|---|
| EFI | `a2c1063b4d4ceed1f0b9fe47fe455f61f89bf985000f09dc97631483d62cf15c` |
| Staged rootfs tar | `72de6c249486be5b2ea268bd8c89dbbfb49b15f158ef25c6abbb9bd497ecc348` |
| Worker | `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797` |
| Original full serial, not the extracted record | `f8f0704676b51a2e4df3f240ac450b59c2246a4b3b1cf0c4bc9b8bad67a1ba73` |

### Earlier peer measurements

`scripts/run-qemu-quota-peer.sh` copies a prebuilt plain-QEMU UEFI image into a private directory, then boots two vCPUs with KVM, 1 GiB of guest memory and a private NVMe rootfs. Set `PEER_EFI` to select the EFI (built with `RK_REQUIRE_IOMMU=0`). The program uses the existing `/bin/snap_xboot` single-fixture launcher, not the cross-boot test's executable or disk. No remote resources are used.

The parent freezes once, thaws an isolated reader and reaps it. It then fills its 16 MiB CoW delta-byte allowance, observes zero free blocks and ENOSPC on a one-byte extension, and holds the allocation until the second reader exits. The same checks still pass after reaping. Both readers are restored from the same handle and report 4,096 free blocks in their own workspace. Guest-local PIDs are restored too, so identify requests by `(phase, id)` and use the parent's wait result to distinguish the children.

| Phase | Validated reads | Validated bytes | Failures | Reads inside quota hold | Median pread | Max pread |
|---|---:|---:|---:|---:|---:|---:|
| Isolated | 32 | 131,072 | 0 | 0 | 3,022.5 ns | 5,157 ns |
| Held quota | 32 | 131,072 | 0 | 32 | 2,918 ns | 4,490 ns |

Replay the checked guest records with `python3 scripts/report-quota-peer.py docs/evidence/quota-peer-qemu.txt`. EFI SHA-256: `884f92e027ea2cb19b50f010cd1cdb50bc3167bbfab29d1fefb249699bd00b53`. These two ordered batches measure guest `pread` on a staged file with byte validation outside the timer. This is overlap with a held quota, not sustained competing I/O, a Jcode tool RPC, a cancellation test, a Nitro benchmark, or production SLO evidence.

### Actual Jcode worker request (separate local experiment)

Set `PEER_WORKER_BIN=target/hook-final-70b38ad08/jcode` and `PEER_EFI` to the EFI identified above, then run `scripts/run-qemu-quota-peer.sh`. Worker mode uses 8 GiB guest RAM and the unchanged prebuilt worker `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`. Each thaw launches a fresh `jcode server exec-worker`, issues 32 sequential `read` calls against the same staged file, and checks the complete result frame, including ID, exact numbered file contents and null error. Timing spans request formatting/write through receipt of the result line. The first request includes worker initialization. Parent PID 120 held a 4 GiB logical disk-delta charge (sparse truncate, not RAM or I/O load), with zero free blocks and ENOSPC before and after the pressure batch. Each reader started with 1,048,576 free blocks.

| Guest boot | Validated calls (isolated / held) | Isolated median | Held median |
|---|---:|---:|---:|
| First completed guest | 32 / 32 | 0.181 ms | 4.364 ms |
| Repeat | 32 / 32 | 0.134 ms | 0.148 ms |

Replay the two 32-call transcripts with `for f in docs/evidence/worker-quota-peer{,-repeat}-qemu.txt; do python3 scripts/report-worker-peer.py "$f"; done`. The first guest transcript was replayed after boot as the reporter was still being installed. The repeat passed the runner including replay. One earlier 1 GiB boot could not mount the large rootfs, and a 4 GiB boot could not reserve the contiguous kernel heap. Neither produced a worker sample. These fixed-order local observations demonstrate completed RPCs under a held quota, not a latency bound, sustained contention, cancellation, Nitro isolation, or p99 acceptance.

### Longer read batches: the tail target is not established

Each row below is a separate local two-vCPU boot with 1,000 validated replies per arm. The same prebuilt worker and the owner EFI from the clean `f07ca7e` cross-boot run were used. The held resource is a logical disk quota, not a tenant continuously writing to disk. The order was fixed before each boot. The first miss is retained, not replaced by the two follow-ups.

| Batch file (`worker-quota-peer-` prefix) | First arm | Isolated p99 (ns) | Held p99 (ns) | Held ≤ 2× isolated? |
|---|---|---:|---:|---|
| `1000.txt` | Isolated | 197,922 | 7,770,028 | No |
| `1000-pressure-first.txt` | Held | 253,479 | 293,719 | Yes |
| `1000-isolated-first.txt` | Isolated | 216,101 | 149,706 | Yes |

Replay a row with `python3 scripts/report-worker-peer.py docs/evidence/worker-quota-peer-1000.txt 1000 isolated-first --check-p99` (the first row must exit 1). Substitute the corresponding file and phase order for the others. `scripts/test-worker-peer.py` replays all three. This measures nearest-rank p99 within a boot, not the cause of the slow run, cancellation under pressure, or a fleet percentile.
