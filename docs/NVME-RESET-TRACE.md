# NVMe frame lifetime under reset timeout

Run `scripts/run-qemu-nvme-reset-timeout.sh` from a local build-capable checkout.
The script builds a temporary archive of HEAD, not the dirty checkout. It uses
QEMU NVMe and Intel VT-d with per-device translation required. The only fault
is loss of the teardown CC.EN clear. The real controller stays enabled and the
real volatile CSTS reads run to the production deadline. No allocator, IOMMU,
wait result or release function is mocked. The guest exits after the probe.

| Point in `crates/hal/src/nvme.rs` | Ownership and release condition |
| --- | --- |
| Initial disable | If RDY does not clear, init returns before allocating new queues. |
| Partial allocation | Before `me` exists, allocation errors can leak earlier frames. They have not been advertised to this device. This is not a tested recovery path. |
| Partial mapping or admin init | After `me` exists, propagated errors drop the controller. Bulk allocation is optional. Dropped frames are releasable only after observed disable and successful revocation if pinned. |
| SQ doorbell to matching CQE | The device may still own a command after the caller's wait times out. A wrong CID or SQ ID does not complete that command. A command timeout alone neither drains the controller nor poisons it against a subsequent submission. |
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
