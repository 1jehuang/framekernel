# Writable file-backed `MAP_SHARED` on the CoW VFS (design, not yet built)

Status: proposal (wolf, 2026-12-03). Reviewers: llama (VFS), panda (mm/CoW),
koala (paging/TLB, only for the cross-address-space zap in section 5).
Builds on the anonymous `MAP_SHARED` work (`FLAG_SHM` leaves,
`mm::ShmOwner`, `linux_abi/shm_anon.rs`).

## Today

- Files are value-typed: `FileRef = Arc<FileData>` is a list of
  `Arc<PageBuf>` pages. A write builds a new `FileData` (sharing untouched
  pages) and installs it at the path. Per-process `wbuf` batches writes.
- There is no inode identity. `SHARED_RO_PAGES` (the CAS cache) is keyed by
  `(Arc ptr of FileData, offset)`.
- `MAP_PRIVATE` and read-only `MAP_SHARED` file pages map CAS frames (zero
  copy). This includes rustc's `memmap2::Mmap` of rlib/rmeta, which is
  `MAP_SHARED|PROT_READ`. That path is hot and must not regress.
- A writable `MAP_SHARED` of a file returns `ENODEV` (LTP `mmap_shared`
  xfail).

## Goals

1. Stores through a shared mapping are visible right away to every other
   shared mapping of the same file, in any process of the namespace.
   `read`/`pread`/`write`/`pwrite` are coherent with the mapping in both
   directions. Linux has one page cache per inode, and so do we.
2. `msync`, `munmap`, `exit`/`exec` and `fsync` write back into the overlay.
3. The read-only CAS layer stays immutable. The first shared write to a
   page copies it into the overlay ("copy-up"). A CAS frame is never mapped
   writable, and the `FLAG_SHM` admission rule in `map_4k_soft_in` enforces
   that.
4. Snapshot semantics are defined, and quota is charged once and up front.

Non-goals for v1: dirty tracking via hardware D bits; coherence for
`MAP_PRIVATE` pages not yet CoW'd (POSIX leaves this unspecified; they keep
the old CAS bytes); shared file mappings across mount namespaces.

## 1. Inode identity (llama)

Give each regular-file entry in `VfsState` a stable `ino: u64`. It is
allocated on create, kept across `write_file_arc`, `rename`, `chmod` and
hard links, and dropped on the last unlink. `CowVfs::fork` copies the
numbers, so they are unique per namespace. `st_ino` and record locks can
reuse it. Key: `(vfs.ns_id(), ino)`.

## 2. The per-inode page object

```
struct FileShm {            // one per (ns, ino) with a live shared mapping
    pages: SpinLock<BTreeMap<u64 /*pgidx*/, ShmOwner>>,  // copied-up pages
    dirty: SpinLock<BTreeSet<u64>>,   // v1: every copied-up page
    vfs: CowVfs,            // share() handle, for writeback from Drop
    ino: u64,
    ro_mappers: SpinLock<Vec<(Pml4Id, u64 /*va of pgidx 0*/, Range)>>,
}
VfsState.shm: BTreeMap<ino, Weak<FileShm>>   // registry
```

`Vma.shm` (added for anonymous memory) points at this object for
`MAP_SHARED` file VMAs, and `Vma.file_off / 4096` is the page index. Splits
and fork already carry the `Arc`. Anonymous and file objects share the
`ShmOwner` map and fault code. The file variant adds the backing inode.

## 3. Fault path

For a `MAP_SHARED` file VMA, at page `i`:

1. Read the current `FileRef` from the VFS first (VFS lock), then take the
   object lock. The order is VFS, then object, then `SHARED_REFS`. Never
   the reverse.
2. If the object holds page `i`, `map_4k_shm` it with the VMA's protection.
3. Otherwise, on a read fault of a read-only VMA, map the CAS frame
   read-only exactly as today and record the mapper in `ro_mappers`. This
   is the rustc hot path: no copy and no object page.
4. Otherwise (a write fault, or a writable VMA), copy-up:
   - reserve 4 KiB of VFS delta quota; failure gives `SIGBUS`, as Linux
     does for a shmem `ENOSPC` write fault;
   - `alloc_frame_charged` (failure is the memcg OOM path);
   - copy the file page in (zeros past EOF within the last page);
   - `into_shm`, insert it, mark it dirty, `map_4k_shm`;
   - zap read-only CAS mappers of page `i` (section 5).
5. Past EOF (beyond the last page): `SIGBUS`, never a zero page (Linux).

The CAS frame is only ever read during copy-up, so the layer stays
immutable for every other tenant and namespace.

## 4. Syscall coherence

When `VfsState.shm` has a live object for the inode:

- `write`/`pwrite`/`writev`: bypass `wbuf`. Bytes for pages present in the
  object go into the object frame (through a HAL `ShmOwner` write helper,
  `copy_to_frame`). Other bytes go to `FileData` as today. Size changes
  update `FileData.len`.
- `read`/`pread`: object pages win, and the rest comes from `FileData`.
- `mmap` of a file that has a pending `wbuf` flushes it first. A process
  that has the file in `wbuf` when another process creates the object
  flushes it on its next syscall. The `syscall_observes_wbuf` hook is
  extended to cover the inode's object.
- `ftruncate` shrink: drop object pages at or beyond the new EOF, and zap
  their leaves in every mapper (section 5), so later accesses `SIGBUS`.
  Grow: no object change. New pages fault as zero copy-ups.
- `stat` size is `FileData.len`, which writes keep current.

## 5. Cross-address-space zap (koala)

Copy-up and truncate must remove one page's leaves from other address
spaces. Each object records its mappers (`ro_mappers`, plus the writable
mappers registered at map time) as `(root, va base)`, so there is no
general rmap. The HAL primitive is
`paging::unmap_in_root(root, va) -> Option<Unmapped>`: clear the leaf under
that root's table lock, then do one scoped `flush_all_cpus_scoped`,
batched per copy-up. An unacknowledged flush leaks the frame
(`reclaim_leaf`), exactly like `unmap_range`. Mapper entries are removed at
munmap, exec and exit. Open question for koala: per-root locking versus a
single global lock for v1. Copy-ups are rare compared with faults.

## 6. Writeback

`writeback(obj)`: under the object lock, take the dirty set and clone the
dirty frames into fresh `PageBuf`s (4 KiB copies; skip pages equal to the
current `FileData` page). Release the lock, then `write_file_arc`. The
delta was already reserved at copy-up, so writeback cannot fail on quota.

Triggers:
- `msync(MS_SYNC|MS_ASYNC)` (both synchronous in v1) and `fsync`/`fdatasync`;
- `munmap` of a range: write back the covered pages;
- the last `Arc<FileShm>` dropped (exit, exec, final munmap): `Drop` writes
  back through the stored `vfs` handle, then releases the owners;
- freeze, and before `exec` of a file that has a live object.

Object frames stay authoritative until the object dies, so writeback only
materialises bytes for `FileData` readers: snapshots, `exec`, CAS publish,
and other namespaces.

## 7. Snapshots

- **freeze**: write back every object reachable from the frozen tree, then
  capture the VFS (the frozen files hold the bytes as of freeze). In the
  cloned address space, drop `FLAG_SHM` leaves with a `clone_tree` mode
  that skips them, so no frame is shared with the live tree. Give the
  captured file VMAs fresh, empty objects bound to the snapshot's VFS fork,
  so thaw refaults from frozen `FileData`. A thawed clone never sees live
  writes, and the live tree never sees the clone's writes.
- Anonymous `MAP_SHARED`: freeze snapshots each object copy-on-write
  (the frames are shared and become read-only in every holder; a write
  copies the page into the writer's object). Each thaw gets its own CoW
  copy, shared by every process of the thawed tree.
- **export/import**: private pages are named by `(path, offset, digest)` as
  today, which is correct after writeback. Shared mappings travel in an
  optional 7th blob of process 0: anonymous objects as tables of
  `(page index, body digest)` over the image's deduplicated page bodies,
  and each shared VMA as `(proc, range, prot, anon object | image file,
  file offset)`. Import rebuilds one object per anonymous entry (charged,
  bounded by the same free-frame check as private pages) and rebinds file
  entries to the importer's file of that name, which must hold the frozen
  digest, as for private file pages. A shared mapping of an unlinked file
  cannot be exported (`EINVAL`): another VFS has no name to rebind it to.
  `scripts/run-qemu-xboot.sh` checks a two-process anonymous and file
  sharing tree across boots.
- **rollback** while a live object exists for a file the rollback changes:
  `EBUSY` in v1. That avoids silently diverging mappings. Known gap: a
  rollback with any live shared file mapping in the namespace stays
  `EBUSY` until objects can be rebound to the rolled-back files.

## 8. Quota

- **memcg**: each object page is charged once, at copy-up, no matter how
  many processes map it, and uncharged when the frame is freed (last leaf
  plus owner). Read-only CAS mappings stay uncharged, as today.
- **VFS delta**: 4 KiB is reserved per copy-up (`SIGBUS` on failure) and
  turns into the real delta at writeback. Truncate releases reservations
  for dropped pages.
- **Shared-reference table full**: copy-up fails with `SIGBUS`. There is no
  silent private fallback, which would break `MAP_SHARED`.

## 9. Tests (each host-verified)

LTP:
- `mmap_shared` (clears the xfail);
- `mmap_shared_file_xproc`: two processes with separate `open`s, store
  then `pread` and `pwrite` then load, both ways;
- `mmap_shared_file_msync_exec`: msync, then fork+exec `cat` sees the bytes;
- `mmap_shared_file_exit`: the child writes and exits without msync, and the
  parent's `read` sees the bytes;
- `mmap_shared_file_trunc`: `SIGBUS` after shrink;
- `mmap_shared_file_rocas`: an existing read-only shared mapping sees a
  later shared write (copy-up zap).

Elsewhere:
- syscall_accept: freeze, live write, thaw; the clone sees frozen bytes. A
  second namespace keeps reading the original CAS bytes.
- quota: `memory.max` gives memcg OOM, and a delta quota gives `SIGBUS`.
- Kani: copy-up never maps a CAS frame writable; writeback cannot exceed
  the reserved delta.

## 10. Commit plan

1. VFS `ino`, no behaviour change (llama review).
2. HAL `unmap_in_root` and `ShmOwner` read/write helpers, with a proof
   (koala).
3. `FileShm` object and fault/copy-up behind `MAP_SHARED` file VMAs, plus
   syscall coherence and writeback (panda, llama).
4. Snapshot handling, then the LTP xfail removal.

## 11. Review amendments (llama, 2026-12-03)

These override the sections above where they conflict.

1. **No writeback in `Drop`.** The last `Arc<FileShm>` can drop while the
   VFS or mm lock is held. Instead, `Drop` moves its dirty owners onto a
   per-namespace pending queue. The queue is drained at the next point where
   no VFS lock is held: syscall exit, `msync`, freeze.
2. **Writeback is keyed by inode, not path.** Use `VfsState::write_ino(ino,
   pages)`. If no name links the inode any more (it was unlinked while
   mapped), this is a no-op that just frees the pages, as on Linux. A rename
   while mapped writes to the new name.
3. **wbuf.** Each namespace has an `AtomicBool shm_live` (like the `links`
   flag). While it is set, `write` skips `wbuf` for inodes in the registry.
   Each namespace also keeps a registry of inodes with pending wbufs, which
   `mmap(MAP_SHARED)` force-flushes, so a `write` is visible to a mapper as
   soon as it returns. While `shm_live` is clear, the cargo/rustc hot path is
   unchanged.
4. **Fork.** `CowVfs::fork` starts with an empty shm registry and never
   copies Weaks across namespaces. `share()` handles see the same registry.
5. **CAS key ABA.** Read-only CAS mappers of a page are zapped (and the
   flush acknowledged) before the old `FileData` Arc can drop, so its
   pointer can't be reused as a `SHARED_RO_PAGES` key while a stale leaf is
   still mapped.
6. Section 1 landed as a side table (`VfsState.inos`, fk31 4cf839c).
