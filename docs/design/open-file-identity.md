# Open files reference the inode, not the path (design)

Status: proposal (wolf, 2026-12-03). Reviewer: llama (VFS). Follows
12ce7f1 (stable `st_ino`) and cec3c78 (real hard links).

## Problem

`FdEntry::File { path, .. }` re-resolves the path on every operation. This
breaks four Linux behaviours that real workloads depend on:

- **unlink while open:** `tempfile`, cargo lock and scratch files, and
  git's `tmp_objdir` all unlink a file and keep using the fd. Linux keeps
  the data alive until the last close.
- **rename while open:** after `rename(a, b)`, an fd opened on `a` must
  still reach the same file (now at `b`).
- **fstat on an unlinked file** must report `st_nlink == 0` and the same
  `st_ino`.
- **quota** stays charged until the last close.

## Design

### 1. `OpenFile` (one per namespace and inode with live fds)

```
pub struct OpenFile {
    ino: u64,
    state: SpinLock<Name>,
    uncharge: Arc<AtomicUsize>,   // the namespace's deferred-uncharge cell
}
enum Name {
    Linked(String),                       // the current path of the inode
    Orphan { entry: FileRef, mode: u16, charge: usize },   // nlink 0
}
VfsState.open: BTreeMap<u64 /*ino*/, Weak<OpenFile>>   // not snapshot-captured
```

`FdEntry::File.path: String` becomes `file: Arc<OpenFile>`, and
dup/fork/`SCM_RIGHTS` clone the Arc. The 55 sites that read the path call
`fd_path()`, which returns the current name. The orphan IO paths
(read/pread/readv, write/pwrite, ftruncate, fstat, mmap, lseek SEEK_END)
match on `Name` instead. `open` calls `CowVfs::open_file(path)`, which gets
or creates the object, so every fd for an inode in the namespace shares it.

### 2. VFS hooks (all O(changed names))

- **rename:** for each moved `(from, to)` whose inode is in `open`, set the
  object to `Linked(to)`. The moved set is already computed.
- **unlink / rename-over** of an inode's last name while the object is
  live: the payload and the byte charge move into `Orphan`, and the overlay
  entry is hidden as today. The charge stays in `delta_bytes`.
- **unlink of one hard link:** if the object names that path, repoint it
  to a surviving link.
- **rmdir** of an open directory: the object becomes an orphan directory.
  `getdents` then returns only `.` and `..`, and `openat(dirfd, ...)`
  returns `ENOENT`, as on Linux.

Lock order: VFS → OpenFile. `fd_path` takes only the OpenFile lock.

### 3. Last close

`Drop for OpenFile` never takes the VFS lock (llama's rule from the
shared-mmap review, because fd tables can drop while the VFS lock is
held). It adds an orphan's `charge` to the namespace's `uncharge` atomic.
`VfsState` folds that atomic into `delta_bytes` at the top of every quota
check, so released bytes come back right away and without locks. The
`FileRef` Arc frees the frames. The registry's `Weak` entry is pruned
lazily on the next lookup.

### 4. Orphan IO

- **read / mmap:** use `entry` directly. MAP_PRIVATE maps the frames, as
  for named files.
- **write:** skip `wbuf`, `FileData::write_at` on the object's private
  copy. Growth checks quota against the namespace and adds to `charge`.
- **fstat:** same `st_ino`, `st_nlink` 0, the real size and mode.
- **`/proc/self/fd/N`:** the readlink target is `"<last path> (deleted)"`,
  as on Linux.

### 5. wbuf

`wbuf` stays keyed by path (it is per process and short-lived). Before
the VFS hides an open inode's last name, the unlinking process flushes its
own `wbuf` (it already does for unlink). Another process's pending wbuf
for that path is flushed by the existing rule that flushes before any
observing syscall: its next write lands in its wbuf, and the flush writes
to the path. To prevent that resurrection, `flush_wbuf` publishes through
the fd's `OpenFile` (orphan-aware) rather than through the path. The wbuf
record holds the Arc for this purpose.

### 6. Snapshots (documented behaviour)

- **In-host freeze/thaw (as built):** the open-file table (open inodes
  and orphans) is one `Arc<OpenTable>` per namespace, copy-on-write. A
  snapshot carries it by reference (O(1), CRIU-like), so an fd frozen on an
  orphan keeps the payload as it was at freeze: later live writes go to the
  live copy. Thaw (`fork_from`) adopts the table, charges each orphan to
  the clone namespace, and clears liveness; `sever_external_fds` re-holds
  each cloned description (`rehold`), and inodes no clone fd holds are
  swept. A VFS-only `fork()` (control plane, bench, fuzz: no fds) starts
  with an empty table. Diff baselines drop the table so they never pin an
  orphan past its last close.
- **Image export/import:** fds on orphans are carried as `FD_ORPHAN` +
  `OBJ_ORPHAN_PAGES` (mode, length and a per-page table naming the image's
  ordinary digest-checked, deduplicated page bodies; holes cost one byte
  per page), never `EBUSY`, at any size the image holds. Import bounds the
  orphans' total length by the importer's free delta quota before
  allocating (`ENOSPC` otherwise), then adopts each payload as an orphan in
  the importer namespace, and re-opens fds on linked files by
  identity (`open_handle`), so a rename or unlink after import keeps them
  on their inode. Older images' inline `OBJ_ORPHAN` (up to 64 MiB) still
  import. Images never carry handle keys (paths with NUL are
  rejected).
- **ROLLBACK:** the open objects are left alone. A linked object whose
  name no longer exists after rollback behaves as unlinked (orphan with
  the pre-rollback payload). This matches "file deleted under an open fd".
- **S3 incremental delta (known gap, from cec3c78):** `diff_since` exports
  each hard-link name as its own `FileModified`, so applying the delta
  gives independent copies. The content is right, but the sharing and
  `st_nlink` are lost. A fix would add a `Linked { to }` change kind.

### 7. O_TMPFILE

The cheap version: `open(dir, O_TMPFILE | O_RDWR)` creates an orphan
directly (fresh ino, empty payload). `linkat(fd, "", AT_FDCWD, new,
AT_EMPTY_PATH)` materialises it. If `linkat` with a dirfd turns out to need
a larger refactor, v1 returns `EOPNOTSUPP` for `O_TMPFILE`, which glibc
and `tempfile` handle by falling back.

## Tests (each verified on host Linux)

LTP:
- `unlink_open`: write → unlink → read/pwrite/fstat (`nlink` 0, same
  ino) → `statfs`/delta still charged → close releases. Also another fd
  from `dup` and a forked child.
- `rename_open`: open → rename → fstat/read through the old fd sees the
  new name's file. Rename-over of the open file's name makes it an orphan.
- `tmpfile`: `O_TMPFILE` write + `linkat` (or `EOPNOTSUPP`).
- `proc_fd_deleted`: `readlink(/proc/self/fd/N)` ends with `" (deleted)"`.

Elsewhere:
- snap_xboot (xboot gate): an fd on an unlinked file is frozen; the live
  process then rewrites it. A local thaw and a cross-boot import + thaw
  both read the frozen bytes, see `nlink` 0 and `(deleted)`, and can
  write; the live copy is unaffected.
- Unit tests: deferred uncharge, rename repointing, hard-link repointing,
  snapshot/fork carrying orphans, user paths never reaching handle keys.
