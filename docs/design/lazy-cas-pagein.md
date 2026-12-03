# Lazy CAS page-in from NVMe

Status: M-lazy-1 implemented (4ec8517), **opt-in** behind feature `lazy-rootfs`
since ba520c0; eager streaming is the default. See "M-lazy-1 results" below.

## Problem: cold boot is dominated by the eager rootfs read

M24b streams the **whole** rootfs tar into RAM before the first user instruction runs.
The numbers below come from the M24b serial lines in QEMU (cloud-qemu, TCG/KVM mix). The
cycles are TSC; at roughly 2.5-3 GHz the right-hand column is the approximate time.

| rootfs | entries | 512 KiB reads | bytes | cycles | approx time |
|---|---|---|---|---|---|
| default jcode rootfs | ~1,000 | 1,562-1,606 | ~0.8 GB | 1.8-18 Gcyc (median ~4-6) | 1.5-2.5 s |
| rustc rootfs (guppy) | 69,802 | 4,895 | ~2.4 GB | 12.9-31.9 Gcyc | 5-12 s |
| small CI image | 7 | 5 | 2.5 MB | 66 Mcyc | ~25 ms |

For comparison, everything else in `[boot]` adds up to about 0.4 s in QEMU: EBS ~105 ms,
SMP ~35 ms, the LAPIC selftest ~30 ms and the PCI scan ~250 ms. The paging/direct-map
phase scales with RAM. Against the ~100 ms cold-boot goal, the rootfs read is 10-100x
over budget, and it also pins about 0.8-2.4 GB of RAM per booted image. That breaks the
"idle tenants hold ~0 RAM" invariant.

There is **no c8a metal M24b timing log yet**. The next c8a-combined run should record
the M24b line and the NVMe A/B line (the IRQ marker is now gated) so the table gains a
metal row.

## Design

1. **Boot reads only metadata.** Reuse `tarfs::LazyTarIndex::scan_nvme` (M51), which
   reads 512 B headers and skips payloads. Better still, build a **prebuilt index blob**
   offline (`build-rustc-rootfs.sh`): the entries are sorted `(path, mode, size,
   data_lba, blake3)`, and the blob is read in a single run of contiguous 512 KiB reads
   (~70k entries x ~64 B = ~4.5 MB, about 9 reads). The kernel verifies the blob hash
   against the image header. Expected cost is low tens of ms.
2. **File data becomes a CAS object.** The content hash comes from the index.
   `vfs` inodes for lower-layer files point to `(cas_hash, data_lba, size)` and hold no
   bytes.
3. **A shared page cache keyed by CAS hash.** It is a single global
   `BTreeMap<(Hash, page_idx), Frame>` (later a radix tree) on top of the unified frame
   allocator. Every tenant and fork that maps the same object shares the same
   read-only frames. This is what makes the cross-tenant justrust cache work. CoW
   overlays stay as they are: writes copy into a tenant-private upper layer.
4. **Fault and read path.** `read()` and file-backed `mmap` faults look up the cache. On
   a miss they allocate frames, charged to a global cache pool rather than the tenant,
   and issue an NVMe read for the page range with readahead (start at 128 KiB, double up
   to 512 KiB on sequential access). The faulting task sleeps on an IRQ-driven completion,
   which is the IRQ CQ just landed in 2c31e99, so other tasks keep running.
5. **Per-CPU I/O queues: the real consumer.** Concurrent misses from many CPUs during
   cargo builds need lock-free submission. Use one SQ/CQ pair per CPU (max_q=2048 on
   QEMU; Nitro EBS exposes many queues) with MSI-X vector per queue routed to that CPU.
   This is the deferred item (2) from the NVMe task, and it is justified only once this
   path exists.
6. **Integrity.** Verify each object's blake3 on first fill. Do it per page with a
   precomputed per-4 KiB hash list in the index, so partial reads are verifiable.
   A mismatch returns `EIO`, never a panic.
7. **Eviction.** A clean CAS page is reclaimable at any time with no writeback. Use LRU
   under memory pressure and drop the cached pages of idle tenants first. Snapshots stay
   O(1) because they reference hashes, not frames.

## Rollout and gates

- **M-lazy-1:** ship the index blob plus lazy `read()`, keeping eager mode behind a flag.
  Gate: a QEMU boot marker `rootfs lazy: index N entries in X ms, resident Y KiB` with
  X < 50 ms on the rustc rootfs, and jcode-acceptance plus run-qemu-rustc still green.
- **M-lazy-2:** file-backed mmap faults (ld.so and rustc's .so files) through the cache.
  Gate: a page-in counter marker plus the rustc acceptance test.
- **M-lazy-3:** per-CPU NVMe queues. Gate: an A/B of parallel cargo build page-in on c8a.
- **Proof obligations:** Kani on cache insert/lookup aliasing (one frame per
  `(hash, idx)`) and on quota accounting (cache frames are never charged to a tenant).

## M-lazy-1 results (cloud-qemu, KVM)

Mount only (M24b marker): default rootfs 24 vs 66 Mcyc (medians, n=10 each);
rustc rootfs 16 Mcyc / 1 NVMe read vs 4654 Mcyc / 1581 reads. Page-in on the
default image: 3 files, 2.4 MB, 0 hash failures.

End to end, n=10 interleaved `run-qemu-rustc.sh` pairs on 4ec8517 (median of
each run's `[bench-summary] med` cycles, all rc=0):

| workload        | lazy  | eager | delta |
|-----------------|-------|-------|-------|
| build           | 742M  | 709M  | +5%   |
| 20-cargo-test   | 1577M | 1361M | +16%  |
| 40-concurrency  | 141M  | 87M   | +62%  |

Every lazy 40-concurrency run is slower than every eager run. `med` is the
steady-state repetition, so this is a per-read/exec cost, not first touch.
Suspects to profile: the global `lazyfs` SpinLock + BTreeMap lookup on every
`read_file`, sha256 work on the hit path, and losing the eager path's
per-file `Arc` sharing in forks. Lazy stays opt-in until this A/B is neutral.

## Risks

- First-touch latency moves into workloads, roughly 100 us per 512 KiB miss on EBS.
  Mitigate by preloading a recorded working-set list per image (the trace from an
  acceptance run).
- Fault-time sleeping needs the page-fault path to block safely. Check this against the
  `resolve_fault` work (panda).
