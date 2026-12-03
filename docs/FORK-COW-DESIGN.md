# Fork CoW Design (P2.4): lazy private-leaf CoW, then shared leaf PTs

Status: design, approved by dromedary 2026-12-03, before coding. Owner: panda.
`hal/src/mm.rs` hunks are coordinated with horse and chick.

## Problem (measured)

`paging::fork_tree::populate` deep-copies every private 4 KiB leaf at fork
(`alloc_leaf` + `copy_leaf`). fork_rss (KVM, n=15, median):

| parent RSS | fork      | fails |
|-----------:|----------:|------:|
| 64 MB      | 10.5 ms   | 0     |
| 512 MB     | 96.5 ms   | 0     |
| 2 GB       | ENOMEM    | 15/15 |

So fork is a full memcpy and is charged twice. Live-snapshot thaw has the same
problem: lion's snap_bench (100 MB) puts `thaw_pml4_ns` at 11.0 of 11.3 ms.

## Phase A: real CoW for private leaves

1. **Per-frame refcount (hal, lock-free).** Add a `u16` count per physical
   frame, in a dense array installed at boot like the dmaguard tags.
   - Meaning: 0 or 1 is exclusive, 2 or more is CoW-shared.
   - `cow_get`/`cow_put` use a single atomic RMW and saturate, with no lock on
     the fault path.
   - The global `SHARED_REFS` table (capacity 2^17, locked) stays for the
     CAS/file cache only. It cannot hold 512k private pages.
2. **Fork (`populate`, level 1).** For a writable private leaf:
   - clear `FLAG_WRITABLE` in parent **and** child;
   - set the software bit `FLAG_COW` (an available PTE bit);
   - `cow_get(frame)`. No allocation and no copy.

   Read-only private leaves are aliased the same way without `FLAG_COW`.
   After the walk, the parent's RO downgrade is flushed once, as a batched
   full flush of its PCID. Under SMP3b this goes through chick's shootdown
   path (`06e88ad` lock spinners answer shootdowns); until then the flush is
   CPU-local, which is correct because the fork is CPU-serialized.
3. **Write-protect fault** (`#PF` with P=1, W=1, U=1, leaf has `FLAG_COW`),
   in `resolve_fault`:
   - **count == 1:** re-enable W in place, with no copy (the last-sharer fast
     path).
   - **count > 1:**
     1. Charge memcg. Over `memory.max` gives `Fault::MemcgOom`, then an OOM
        kill (SIGKILL), never a panic.
     2. `alloc_leaf` and copy 4 KiB.
     3. Install the copy RW, then `cow_put(old)`.
     4. Flush the one VA locally.
   - The dmaguard `claim_user` is called on the new frame. A frame with DMA
     pinned is never CoW-shared: fork copies it eagerly, as today.
4. **Kernel writes break CoW like Linux.** `hal::uaccess::copy_to_user` (and
   futex word writes, the snapshot import, `read()` into a user buffer) already
   retry through `resolve_fault` on a fault. They currently run with CR0.WP=1,
   so a kernel write to an RO CoW PTE faults and goes through the same
   step 3. Two things to add:
   - (a) assert CR0.WP=1 at boot and on every AP;
   - (b) make the uaccess fault classifier pass "write + present" to the
     resolver instead of reporting EFAULT.

   Test: the child `read()`s a pipe into a CoW page, then the parent still
   sees its old bytes and the child sees the new ones. This goes in
   `fork_private.c`, plus an LTP case.
5. **Free and exit.** Unmap or `destroy` of a `FLAG_COW` leaf calls
   `cow_put`, and the frame is freed only on the transition 1 to 0
   (`try_dealloc_frame`, with the existing dmaguard `on_free`).
6. **Semantics.**
   - **MAP_SHARED:** unchanged, aliased with W and never `FLAG_COW`.
   - **MADV_DONTFORK:** the leaf is skipped.
   - **MADV_WIPEONFORK:** the child gets demand-zero (no leaf).
   - **mprotect(PROT_WRITE) on a `FLAG_COW` leaf:** keeps W clear, and the
     fault does the break.
   - **mprotect(RO):** clears W but keeps `FLAG_COW`.
7. **Snapshot and reseed: unchanged API.**
   - Freeze and export read frames, and a CoW-shared frame reads the same
     bytes.
   - Thaw clones through the same `populate`, so it becomes O(PTEs) without
     memcpy.
   - The CSPRNG reseed stays in `spawn_child_context`, tested by
     `every_spawned_child_context_is_reseeded`.

## Phase B: share leaf page tables (approved design, after A is green)

- Refcount PT frames.
- At fork, alias the PD entry and clear W at the PMD level, so writes through
  the shared PT fault.
- On a write fault under a shared PT, copy that 4 KiB PT page (512 PTEs,
  applying the Phase A CoW marking) and then retry. Fork drops to
  O(#PMDs) = RSS / 2 MiB.

## Proofs (Kani, hal, mem64 runner)

- `prove_cow_refcount_conserved`: over any sequence of fork / break / unmap /
  exit on a model with 2 or 3 address spaces and N frames, each frame's count
  equals the number of leaves that map it. A frame is freed iff the count
  reaches 0, and never twice.
- `prove_cow_no_write_through_shared`: no PTE with W=1 maps a frame whose
  count is 2 or more (private CoW), checked after every operation.
  (Phase B: no PTE with W=1 lies inside a PT whose count is 2 or more.)
- Both harnesses run on the production `cow_get`/`cow_put`/`populate` level-1
  logic through the existing `ForkMemory` trait.

## Gates

- `run-qemu.sh`
- `run-qemu-rustc.sh`
- `run-qemu-forkrss.sh`: 64 / 512 / 2048 MB with fails=0, reported against
  Linux on the same host
- LTP with the new CoW `read()` case
- the Kani harnesses above
- a rustc sys-time A/B through qbench
