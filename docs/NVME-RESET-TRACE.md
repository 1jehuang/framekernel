# NVMe frame lifetime under reset timeout

Run `scripts/run-qemu-nvme-reset-timeout.sh` from a local build-capable checkout.
The script builds a temporary archive of HEAD, not the dirty checkout. It uses
QEMU NVMe and Intel VT-d with per-device translation required. In the reset-loss
case the teardown CC.EN clear is suppressed. The emulated controller stays
enabled and the real volatile CSTS reads run to the production deadline.
Separate cases inject allocation and initialization errors. The guest exits after the probe.

| Point in `crates/hal/src/nvme.rs` | Ownership and release condition |
| --- | --- |
| Initial disable | If RDY does not clear, init returns before allocating new queues. |
| Partial allocation | Before `me` exists, failure at any of the six initial allocations refunds every earlier unpublished frame. All six positions are exercised. |
| Partial mapping or admin init | After `me` exists, propagated errors drop the controller. Bulk allocation is optional. Dropped frames are releasable only after observed disable and successful revocation if pinned. |
| SQ doorbell to matching CQE | The device may still own a command after timeout. A wrong CID or SQ ID does not complete it. `c69430f` blocks reuse of both queues and CPU access to their shared DMA buffers after ambiguous completion; see the separate `scripts/run-qemu-nvme-command-timeout.sh` probe. The timeout does not itself drain the controller. |
| Drop with RDY clear | The control run drops a successfully initialized controller. Check all surviving admin/IO queue pages, DMA buffer, PRP list and bulk pages individually, and count frames returned to the allocator. |
| Drop with RDY stuck | Check the same page classes stay pinned and granted to the same device and no frames return. This is quarantine by retention, not revocation, retry or a guarantee that DMA stopped. |

The reset-loss probe drops initialized controllers after Identify, not with a deliberately
outstanding I/O. A separate partial-init sequence now injects all six initial
allocation failures, then errors after each of the six successful DMA grants
and after the device accepts creation of its I/O queue pair. Each run checks
the exact error, restores allocated-frame and ledger counts, and checks that
each recorded mandatory frame is no longer pinned. The following controller
initialization succeeds. These runs use a working reset and invalidation;
they do not establish safety with a failed IOTLB invalidation or a late
completion after an outstanding command timed out.

The cross-domain reuse witness fills each bounce page with a nonzero byte
before its first DMA grant. After successful reset the test allocates charged
pages in domain 2 until one has exactly the physical address of a retired
bounce page, checks the device no longer has a grant, and reads all 4,096 bytes.
A negative-control build that scrubs only 4,095 bytes panics on the last byte.
After a lost reset, all 134 observed pages stay pinned and a new tenant
allocation is distinct. Neither case exercises a stale remote CPU mapping or
proves that a physical device implements the emulator's reset semantics.

**ENA:** `crates/hal/src/ena.rs` resets at initialization, tracks outstanding TX slots
and posts RX buffers. An admin timeout, successful TX completion, or an empty
TX ring is not evidence that all admin, RX and TX DMA stopped. There is no
corresponding device-wide `Drop` drain/revoke gate tested here. Do not infer
that ENA queue memory can be reclaimed on timeout or partial initialization.

**Nitro:** No cloud instance or physical hardware used. Neither real EBS NVMe
reset/drain timing nor ENA teardown on Nitro is established by these results.

Local QEMU observation (December 8, 2026, base `59cde76`): clean reset
released 134 frames. With the reset write lost, all 134 remained pinned and
granted, and the allocated-frame count did not decrease.

### Physical qualification record (not run)

Use this record for a separately authorized hardware qualification. Do not fill
it from QEMU logs or treat it as authorization to reset a live volume.

| Record for one attempt | Evidence to retain |
| --- | --- |
| Candidate and device | Source and EFI digest, boot and attempt IDs, host and firmware inventory, controller identity, PCI function and remapping domain. Use an opaque ID for each test-owned frame so events can be correlated without publishing physical addresses. |
| Outstanding operation | Queue and command IDs, doorbell submission, affected frame IDs and their grants. Distinguish a matching completion from a timeout or unrelated completion. |
| Confirmed retirement | Ordered evidence for the same attempt: basis for concluding the controller can no longer access the frames, completed mapping revocation and invalidation, pin release, then allocator reuse. Name the device or platform guarantee relied on and the observation that satisfies it. |
| Unconfirmed retirement | Record which step was missing. Show the same affected frames remain unavailable for reuse and retries do not silently replace their queues. A demonstrated quarantine is **not** a demonstrated drain. |

Keep the original logs, their digests, and the observation interval. A clear
ready bit, unchanged sector, or interval with no reported IOMMU faults does
not by itself establish that outstanding DMA has retired. If events cannot be
attributed to the same device and attempt, record **inconclusive**; do not use
that trace to justify releasing frames.
