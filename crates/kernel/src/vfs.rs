//! Snapshot-native Content-Addressed / Copy-on-Write VFS (100% safe Rust).
//!
//! Each sandbox owns a mutable `overlay` stacked over an immutable chain of
//! `Arc<VfsLayer>` snapshots. Taking a snapshot, forking a parallel sandbox,
//! or rolling back a destructive command is O(1) with zero file copying.

use crate::overlay_move::{plan, under};
use crate::overlay_step::{visible, Slot, Source};
use crate::vfs_errno::{
    link_decide, rename_decide, rmdir_decide, unlink_decide, Anc, Fail, Kind, RenameAct,
    RenameFacts,
};

/// The `VfsError` of a proved errno decision.
fn fail_err(f: Fail) -> VfsError {
    match f {
        Fail::NoEnt => VfsError::NotFound,
        Fail::NotDir => VfsError::NotDir,
        Fail::Busy => VfsError::Busy,
        Fail::Exist => VfsError::AlreadyExists,
        Fail::Inval => VfsError::InvalidPath,
        Fail::IsDir => VfsError::IsDir,
        Fail::NotEmpty => VfsError::NotEmpty,
        Fail::Perm => VfsError::NotPermitted,
    }
}
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cas::CasDigest;
use crate::filedata::FileData;
use core::sync::atomic::{AtomicBool, Ordering};
use hal::mm::{SpinLock, SpinLockGuard};

/// Shared, frame-backed file contents (O(1) clone; per-page CoW on write).
pub type FileRef = Arc<FileData>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsError {
    Busy,
    NotEmpty,
    NotFound,
    AlreadyExists,
    IsDir,
    NotDir,
    InvalidPath,
    /// A component exceeds `NAME_MAX` (255 bytes): ENAMETOOLONG, as on Linux.
    NameTooLong,
    QuotaExceeded,
    /// The name is a socket inode: `open` is ENXIO, as on Linux.
    IsSocket,
    /// A lazy lower-layer file could not be paged in (device error or a
    /// content-hash mismatch): EIO, as on Linux.
    Io,
    /// Write through a read-only mount: EROFS.
    ReadOnly,
    /// Rename/link across mounts: EXDEV.
    CrossDevice,
    /// Too many symlink expansions, or `O_NOFOLLOW` on a link: ELOOP.
    Loop,
    /// `link` of a directory (EPERM).
    NotPermitted,
}

/// Linux `NAME_MAX`: the longest single path component, in bytes.
pub const NAME_MAX: usize = 255;

impl VfsError {
    /// Convert to negative Linux x86_64 errno.
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::Busy => -16,          // -EBUSY
            Self::NotEmpty => -39,      // -ENOTEMPTY
            Self::NotFound => -2,       // -ENOENT
            Self::AlreadyExists => -17, // -EEXIST
            Self::NotDir => -20,        // -ENOTDIR
            Self::IsDir => -21,         // -EISDIR
            Self::InvalidPath => -22,   // -EINVAL
            Self::NameTooLong => -36,   // -ENAMETOOLONG
            Self::QuotaExceeded => -28, // -ENOSPC
            Self::IsSocket => -6,       // -ENXIO
            Self::Io => -5,             // -EIO
            Self::ReadOnly => -30,      // -EROFS
            Self::CrossDevice => -18,   // -EXDEV
            Self::Loop => -40,          // -ELOOP
            Self::NotPermitted => -1,   // -EPERM
        }
    }
}

/// Owning readlink view. Snapshots and readers share one origin charge.
#[derive(Clone)]
pub struct LinkTarget(Arc<LinkStorage>);
struct LinkStorage {
    bytes: Vec<u8>,
    _reservation: crate::retained_vfs::Retention,
}
impl LinkTarget {
    fn new(
        ledger: &Arc<crate::retained_vfs::RetentionLedger>,
        bytes: &[u8],
    ) -> Result<Self, VfsError> {
        let n = bytes.len() as u64;
        let reservation = ledger.reserve(n, n).map_err(|_| VfsError::QuotaExceeded)?;
        let mut payload = Vec::new();
        payload
            .try_reserve_exact(bytes.len())
            .map_err(|_| VfsError::QuotaExceeded)?;
        payload.extend_from_slice(bytes);
        Ok(Self(Arc::new(LinkStorage {
            bytes: payload,
            _reservation: reservation,
        })))
    }
}
impl core::ops::Deref for LinkTarget {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0.bytes
    }
}
impl PartialEq for LinkTarget {
    fn eq(&self, other: &Self) -> bool {
        self[..] == other[..]
    }
}
impl core::fmt::Debug for LinkTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.bytes.fmt(f)
    }
}

#[derive(Debug, Clone)]
enum OverlayEntry {
    /// A regular file: shared payload plus its permission bits (`0o7777`).
    /// Mode lives beside the payload so chmod copies up O(1) (no data copy).
    File(FileRef, u16),
    /// A regular file of the lazy NVMe rootfs (M-lazy-1): location and
    /// content hash only; bytes are paged in by `lazyfs::load` on read.
    Lazy(Arc<crate::lazyfs::LazyFile>, u16),
    /// A directory and its permission bits.
    Dir(u16),
    /// An `S_IFSOCK` inode from AF_UNIX `bind`, naming a live socket by id,
    /// with its permission bits (0777 & ~umask at bind).
    Socket(u64, u16),
    /// A symbolic link (`S_IFLNK | 0777`) and its target bytes.
    Symlink(LinkTarget),
    Whiteout,
}

#[derive(Debug)]
struct VfsLayer {
    parent: Option<Arc<VfsLayer>>,
    entries: BTreeMap<String, OverlayEntry>,
    /// Merged view of this layer and every ancestor, whiteouts applied
    /// (`crate::vfs_index`): lookups cost O(1) in layer depth.
    index: crate::vfs_index::PathIndex<OverlayEntry>,
}

/// An immutable, O(1)-cloneable filesystem snapshot handle.
#[derive(Debug, Clone)]
pub struct VfsSnapshot {
    portable_base: Option<Arc<VfsLayer>>,
    custom_namespace: bool,
    layer: Option<Arc<VfsLayer>>,
    /// Some layer may hold a symlink (paths need the component walk).
    links: bool,
    /// The [`VfsState::inos`] table at capture time.
    inos: Inos,
    /// Open inodes and orphans at capture time (the frozen fds' files).
    open: Arc<OpenTable>,
    /// [`VfsState::charges`] and `delta_bytes` at capture time: a rollback
    /// restores them, so the restored payloads stay charged (without this,
    /// write + freeze + rollback zeroed the delta while the bytes stayed,
    /// an unbounded disk-quota bypass).
    charges: Charges,
    delta_bytes: usize,
}

impl OpenTable {
    fn handle_name(&self, key: &str) -> Option<(String, bool)> {
        let o = self.opens.get(&key_ino(key, HANDLE_PREFIX)?)?;
        let deleted = o.name.starts_with(ORPHAN_PREFIX);
        Some((
            if deleted {
                o.last.clone()
            } else {
                o.name.clone()
            },
            deleted,
        ))
    }
    fn orphan_payload(&self, key: &str) -> Option<(FileRef, u16)> {
        let o = self.opens.get(&key_ino(key, HANDLE_PREFIX)?)?;
        match self.orphans.get(&o.name)? {
            OverlayEntry::File(d, m) => Some((d.clone(), *m)),
            OverlayEntry::Lazy(f, m) => crate::lazyfs::load(f).ok().map(|d| (d, *m)),
            _ => None,
        }
    }
}

impl VfsSnapshot {
    /// Name of fd handle `key` at capture time, and whether it was deleted.
    pub fn handle_name(&self, key: &str) -> Option<(String, bool)> {
        self.open.handle_name(key)
    }
    /// Frozen payload and mode of handle `key` if it was an open orphan.
    pub fn orphan_payload(&self, key: &str) -> Option<(FileRef, u16)> {
        self.open.orphan_payload(key)
    }
    /// The same tree without open-file state (a diff baseline must not pin
    /// orphan payloads past their last close).
    fn without_open(&self) -> Self {
        Self {
            open: Arc::default(),
            ..self.clone()
        }
    }
}

/// Per-name disk-delta charges (`delta_bytes == sum`, Verus
/// `link_charge`). A persistent HAMT: clone O(1), each edit path-copies at
/// most `LEVELS + 1` nodes, so snapshots never copy the table.
#[derive(Clone, Debug, Default)]
struct Charges(crate::vfs_index::PathIndex<usize>);

impl Charges {
    fn get(&self, k: &str) -> Option<&usize> {
        self.0.get(k)
    }
    fn contains_key(&self, k: &str) -> bool {
        self.0.get(k).is_some()
    }
    fn len(&self) -> usize {
        self.0.len()
    }
    fn insert(&mut self, k: String, v: usize) -> Option<usize> {
        let old = self.0.get(&k).copied();
        self.0.insert(&k, v);
        old
    }
    fn remove(&mut self, k: &str) -> Option<usize> {
        let old = self.0.get(k).copied();
        if old.is_some() {
            self.0.remove(k);
        }
        old
    }
    /// Zero `k`'s charge, returning what it was.
    fn take(&mut self, k: &str) -> Option<usize> {
        let old = self.0.get(k).copied();
        if matches!(old, Some(c) if c != 0) {
            self.0.insert(k, 0);
        }
        old
    }
}

/// Inode identity beyond the default [`path_ino`]. `Arc` so snapshots and
/// forks stay O(1) (copy-on-write on the first rename/link/unlink after).
type Inos = Arc<InoTable>;

#[derive(Clone, Debug, Default)]
struct InoTable {
    /// Numbers that differ from [`path_ino`] (renamed, linked, or names
    /// whose hash moved away).
    by_path: ByPath,
    /// Capability IDs are never derived from a pathname. These sparse indices
    /// contain only live directories that have been selected for a rooted fd.
    /// `name <-> id`, edited only through the Verus-proved
    /// [`pin_index::Pins`] (mutually inverse; a pin follows its directory
    /// across renames and dies with its name).
    pins: pin_index::Pins<PinMaps>,
    // Newly created directories get a generation at birth, not by leaving a
    // permanent tombstone for every name ever opened with O_PATH.
    dir_birth: BTreeMap<String, u64>,
}

type NameMap = BTreeMap<u64, alloc::collections::BTreeSet<String>>;

/// Hard-link groups (only inodes ever `link`ed): every name of the inode.
/// Their entries always hold the same payload Arc and mode. Owned by
/// [`ByPath`] so every edit goes through the Verus-proved
/// `ino_names::Links` (each member of group `i` is numbered `i`).
#[derive(Clone, Debug, Default)]
pub(crate) struct NameSets(NameMap);

impl Groups for NameSets {
    type K = String;
    fn empty() -> Self {
        NameSets::default()
    }
    fn add(&mut self, ino: u64, k: &String) {
        self.0.entry(ino).or_default().insert(k.clone());
    }
    fn del(&mut self, ino: u64, k: &String) {
        if let Some(s) = self.0.get_mut(&ino) {
            s.remove(k);
            if s.is_empty() {
                self.0.remove(&ino);
            }
        }
    }
    fn drop_group(&mut self, ino: u64) {
        self.0.remove(&ino);
    }
    fn exists(&self, ino: u64) -> bool {
        self.0.contains_key(&ino)
    }
    fn size(&self, ino: u64) -> usize {
        self.0.get(&ino).map_or(0, |s| s.len())
    }
    fn first(&self, ino: u64) -> Option<String> {
        self.0.get(&ino).and_then(|s| s.first().cloned())
    }
}

/// `path -> ino` overrides plus the reverse `ino -> paths` index, kept in
/// step by every edit, so "which names carry inode `ino`" (rollback
/// re-homing an open fd) is O(log n + hits), never a scan of the table
/// (K-b3: rollback work must not grow with the workspace). Every edit goes
/// through the Verus-proved `by_path::Rev` (reverse index == inverse of the
/// forward map, any edit history); [`Maps`] is the trusted std-map glue.
#[derive(Clone, Debug)]
pub(crate) struct ByPath(Links<Maps, NameSets>);

/// Storage of the directory pin index (trusted std-map glue for
/// [`pin_index::PinStore`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct PinMaps {
    ids: BTreeMap<String, u64>,
    names: BTreeMap<u64, String>,
}

impl pin_index::PinStore for PinMaps {
    type K = String;
    fn id_get(&self, k: &String) -> Option<u64> {
        self.ids.get(k).copied()
    }
    fn id_remove(&mut self, k: &String) -> Option<u64> {
        self.ids.remove(k)
    }
    fn id_insert(&mut self, k: &String, v: u64) {
        self.ids.insert(k.clone(), v);
    }
    fn name_remove(&mut self, i: u64) {
        self.names.remove(&i);
    }
    fn name_insert(&mut self, i: u64, k: &String) {
        self.names.insert(i, k.clone());
    }
}

impl PinMaps {
    /// The current name of pinned directory `id`.
    pub(crate) fn name(&self, id: u64) -> Option<&String> {
        self.names.get(&id)
    }
}

/// Storage of [`ByPath`]: `fwd` is the map, `rev` the relation `has`.
#[derive(Clone, Debug, Default)]
pub(crate) struct Maps {
    fwd: BTreeMap<String, u64>,
    rev: BTreeMap<u64, alloc::collections::BTreeSet<String>>,
}

impl Store for Maps {
    type K = String;
    fn empty() -> Self {
        Maps::default()
    }
    fn fwd_set(&mut self, k: &String, v: u64) -> Option<u64> {
        self.fwd.insert(k.clone(), v)
    }
    fn rev_add(&mut self, k: &String, ino: u64) {
        self.rev.entry(ino).or_default().insert(k.clone());
    }
    fn rev_del(&mut self, k: &String, ino: u64) {
        if let Some(s) = self.rev.get_mut(&ino) {
            s.remove(k);
            if s.is_empty() {
                self.rev.remove(&ino);
            }
        }
    }
    fn rev_take(&mut self, ino: u64) -> Vec<String> {
        self.rev
            .remove(&ino)
            .map(|s| s.into_iter().collect())
            .unwrap_or_default()
    }
}

struct FnIssue<F>(F);
impl<F: FnMut() -> u64> Issue for FnIssue<F> {
    fn next(&mut self) -> u64 {
        (self.0)()
    }
}

impl Default for ByPath {
    fn default() -> Self {
        ByPath(Links::new())
    }
}

impl ByPath {
    pub(crate) fn insert(&mut self, p: String, ino: u64) -> Option<u64> {
        self.0.set(&p, ino)
    }
    /// Hard-link groups, read-only (edits go through [`Links`]).
    pub(crate) fn names(&self) -> &NameMap {
        &self.0.groups().0
    }
    /// `link(a, b)`: both name `ino` and join its hard-link group.
    pub(crate) fn link(&mut self, a: &String, b: &String, ino: u64) {
        self.0.link(a, b, ino)
    }
    /// Rename of one name (`from` renumbered `fresh`, `to` carries `ino`).
    pub(crate) fn move_name(&mut self, from: &String, to: &String, ino: u64, fresh: u64) {
        self.0.move_name(from, to, ino, fresh)
    }
    /// `p` stops naming `ino`; returns a surviving hard link.
    pub(crate) fn forget(&mut self, p: &String, ino: u64, fresh: u64) -> Option<String> {
        self.0.forget(p, ino, fresh)
    }
    pub(crate) fn get(&self, p: &str) -> Option<&u64> {
        self.0.rev().store().fwd.get(p)
    }
    pub(crate) fn contains_key(&self, p: &str) -> bool {
        self.0.rev().store().fwd.contains_key(p)
    }
    pub(crate) fn len(&self) -> usize {
        self.0.rev().store().fwd.len()
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.0.rev().store().fwd.is_empty()
    }
    pub(crate) fn keys(&self) -> impl Iterator<Item = &String> {
        self.0.rev().store().fwd.keys()
    }
    pub(crate) fn iter(&self) -> alloc::collections::btree_map::Iter<'_, String, u64> {
        self.0.rev().store().fwd.iter()
    }
    /// Names whose number is `ino` (the `has(ino, _)` row, proved equal to
    /// `fwd^-1(ino)` by `by_path::Rev::paths_exact`): O(log n + hits).
    pub(crate) fn paths_of(&self, ino: u64) -> impl Iterator<Item = &String> {
        self.0.rev().store().rev.get(&ino).into_iter().flatten()
    }
    /// Replace every number `from` with `f()` (portable load issuing
    /// reserved orphan numbers).
    pub(crate) fn reissue(&mut self, from: u64, f: impl FnMut() -> u64) {
        self.0.reissue(from, &mut FnIssue(f));
    }
    #[cfg(test)]
    fn consistent(&self) -> bool {
        let Maps { fwd, rev } = self.0.rev().store();
        fwd.iter()
            .all(|(p, i)| rev.get(i).is_some_and(|s| s.contains(p)))
            && rev
                .iter()
                .all(|(i, s)| !s.is_empty() && s.iter().all(|p| fwd.get(p) == Some(i)))
    }
}

impl<'a> IntoIterator for &'a ByPath {
    type Item = (&'a String, &'a u64);
    type IntoIter = alloc::collections::btree_map::Iter<'a, String, u64>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.rev().store().fwd.iter()
    }
}

/// Default inode number of a normalized path (FNV-1a, odd, nonzero). Names
/// never renamed or linked keep it, so `st_ino` is stable across stats.
pub fn path_ino(norm: &str) -> u64 {
    let mut ino: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in norm.as_bytes() {
        ino ^= b as u64;
        ino = ino.wrapping_mul(0x1000_0000_01b3);
    }
    ino | 1
}

/// A never-before-issued inode number (even, so disjoint from [`path_ino`]).
fn fresh_ino() -> u64 {
    use core::sync::atomic::AtomicU64;
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed) << 1
}

/// Net change to a single path between a base `VfsSnapshot` and a newer `CowVfs` state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsChangeKind {
    /// File created or modified (content or mode), with its content-addressed
    /// digest, byte length and permission bits.
    FileModified {
        digest: CasDigest,
        size: usize,
        mode: u16,
    },
    /// Directory created, or its permission bits changed.
    DirCreated { mode: u16 },
    /// Symbolic link created or retargeted.
    SymlinkCreated { target: Vec<u8> },
    /// File removed (whiteout).
    Removed,
    /// A hard link: this path names the same inode as `to` (a live name,
    /// either in the diff or unchanged since the base). Applied after every
    /// other change, so `to` already has its final content.
    Linked { to: String, size: usize },
}

/// A single entry in an O(changed) workspace diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsDiffEntry {
    pub path: String,
    pub kind: VfsChangeKind,
}

/// `/proc/<pid|self>/ns`: the namespace directory exists for every task
/// (bwrap opens it O_PATH to read namespace ids; missing entries are skipped).
/// `/proc/<pid|self>` and its `ns` subdirectory are synthetic directories.
/// How the component walk sees a looked-up entry (shared by
/// `CowVfs::walk_links` and its Kani proof).
fn walk_node(e: Option<&OverlayEntry>, synthetic: bool) -> crate::pathwalk::Node<'_> {
    use crate::pathwalk::Node;
    match e {
        Some(OverlayEntry::Dir(_)) => Node::Dir,
        Some(OverlayEntry::Symlink(t)) => Node::Symlink(t),
        Some(OverlayEntry::Whiteout) => Node::Missing,
        Some(_) => Node::Other,
        // Synthetic trees are not in the overlay: walk through them.
        None if synthetic => Node::Dir,
        None => Node::Missing,
    }
}

/// Trees served without overlay entries (pseudo-files and directories):
/// the component walk passes through them as directories.
fn is_synthetic(p: &str) -> bool {
    is_proc_ns_dir(p)
        // The mount points themselves too: a rootfs without a `/sys` dir
        // must still resolve `/sys/fs/cgroup/cpu.stat` (std, cargo read it).
        || matches!(p, "/proc" | "/sys" | "/dev")
        || ["/proc/", "/sys/", "/dev/"]
            .iter()
            .any(|t| p.starts_with(t))
}

fn is_proc_ns_dir(p: &str) -> bool {
    p.strip_prefix("/proc/")
        .map(|r| r.strip_suffix("/ns").unwrap_or(r))
        .is_some_and(|pid| {
            pid == "self" || (!pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// One inode's `stat` fields ([`CowVfs::stat_node`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeView {
    pub is_dir: bool,
    pub is_sock: bool,
    /// `st_size`: payload bytes, 4096 for a directory, 0 for a socket.
    pub len: u64,
    /// Full `st_mode` (type and permission bits).
    pub mode: u32,
    /// Link count of the name (directories: as `CowVfs::nlink` reports).
    pub nlink: u64,
    pub ino: u64,
}

/// Per-sandbox Copy-on-Write filesystem with quota enforcement.
///
/// A cheap handle: [`CowVfs::share`] gives another handle to the same
/// namespace (processes in one mount namespace on different CPUs), while
/// [`CowVfs::fork`] makes an independent O(1) CoW copy.
pub struct CowVfs {
    inner: Arc<SpinLock<VfsState>>,
    /// P1.2 mount namespace: `None` is the identity (initial) namespace.
    /// Shared by [`CowVfs::share`], copied by [`CowVfs::fork`].
    mounts: Option<Arc<SpinLock<crate::mounts::MountTable>>>,
    /// P1.2 user namespace: `None` is the tenant's initial namespace.
    userns: Option<Arc<SpinLock<crate::userns::UserNs>>>,
    /// Lock-free mirror of `VfsState::links` for this file namespace, so the
    /// no-symlink fast path costs one atomic load instead of a state lock.
    /// Written only while the state lock is held (symlink, rollback, wrap).
    links: Arc<AtomicBool>,
}

impl core::fmt::Debug for CowVfs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CowVfs").finish_non_exhaustive()
    }
}

impl CowVfs {
    /// Identity of this (shared) namespace, for per-file kernel state such
    /// as POSIX record locks.
    pub fn ns_id(&self) -> usize {
        Arc::as_ptr(&self.inner) as *const u8 as usize
    }

    fn wrap(s: VfsState) -> Self {
        let links = Arc::new(AtomicBool::new(s.links));
        Self {
            inner: Arc::new(SpinLock::new(s)),
            mounts: None,
            userns: None,
            links,
        }
    }
    /// Namespace path (`cwd` + `raw`) to backing path, via the mount table.
    /// `write` refuses read-only mounts (EROFS).
    fn xl(&self, cwd: &str, raw: &str, write: bool) -> Result<String, VfsError> {
        self.xg(cwd, raw, write).map(|(_, p)| p)
    }
    fn path_locked(
        st: &VfsState,
        m: Option<&crate::mounts::MountTable>,
        cwd: &str,
        raw: &str,
        write: bool,
        follow: bool,
    ) -> Result<String, VfsError> {
        if raw.starts_with(HANDLE_PREFIX) {
            return st.resolve_handle(raw);
        }
        let ns = if Self::lexical(st.links, raw) {
            VfsState::normalize_path(cwd, raw)?
        } else {
            Self::walk_locked(st, m, cwd, raw, follow)?
        };
        Self::translate_locked(st, m, ns, write)
    }
    /// `xl_at` plus the namespace lock, held from resolving to the caller's
    /// operation: an fd handle's current name is read in the same critical
    /// section that acts on it, so a concurrent rename cannot redirect the
    /// operation to whatever later sits at the old name.
    fn xg_at(
        &self,
        cwd: &str,
        raw: &str,
        write: bool,
        follow: bool,
    ) -> Result<(SpinLockGuard<'_, VfsState>, String), VfsError> {
        if raw.starts_with(HANDLE_PREFIX) {
            let g = self.inner.lock();
            let p = g.resolve_handle(raw)?;
            return Ok((g, p));
        }
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let g = self.inner.lock();
        let p = Self::path_locked(&g, mounts.as_deref(), cwd, raw, write, follow)?;
        Ok((g, p))
    }
    fn xg(
        &self,
        cwd: &str,
        raw: &str,
        write: bool,
    ) -> Result<(SpinLockGuard<'_, VfsState>, String), VfsError> {
        self.xg_at(cwd, raw, write, true)
    }
    /// Backing path of an already-canonical path or fd handle key.
    fn backing_guard(&self, norm: &str) -> Result<(SpinLockGuard<'_, VfsState>, String), VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let g = self.inner.lock();
        let p = if norm.starts_with(HANDLE_PREFIX) {
            g.resolve_handle(norm)?
        } else {
            Self::translate_locked(&g, mounts.as_deref(), norm.to_string(), false)?
        };
        Ok((g, p))
    }
    /// Open the regular file at canonical `norm` by identity (see
    /// `VfsState::opens`): the fd's handle key and its liveness token.
    pub fn open_handle(&self, norm: &str) -> Option<(String, Arc<OpenToken>)> {
        let (mut g, p) = self.backing_guard(norm).ok()?;
        g.open_handle(&p)
    }
    /// Display name of fd handle `key`, and whether the file was deleted.
    pub fn handle_name(&self, key: &str) -> Option<(String, bool)> {
        self.inner.lock().handle_name(key)
    }
    /// See [`VfsState::rehold`].
    pub fn rehold(&self, key: &str) -> Option<Arc<OpenToken>> {
        self.inner.lock().rehold(key)
    }
    /// See [`VfsState::adopt_orphan`].
    pub fn adopt_orphan(
        &self,
        last: &str,
        data: FileRef,
        mode: u16,
    ) -> Result<(String, Arc<OpenToken>), VfsError> {
        self.inner.lock().adopt_orphan(last, data, mode)
    }
    /// `O_TMPFILE` in namespace directory `dir`; see [`VfsState::tmpfile`].
    pub fn tmpfile(
        &self,
        dir: &str,
        mode: u16,
        linkable: bool,
    ) -> Result<(String, Arc<OpenToken>), VfsError> {
        let (mut g, d) = self.xg("/", dir, false)?;
        g.tmpfile(&d, mode, linkable)
    }
    /// Name handle `key`'s file at `new` (`cwd`-relative); see
    /// [`VfsState::link_handle`].
    pub fn link_handle(&self, key: &str, cwd: &str, new: &str) -> Result<(), VfsError> {
        let (mut g, n) = self.xg_at(cwd, new, true, false)?;
        g.link_handle(key, &n)
    }
    /// See [`VfsState::orphan_payload`].
    pub fn orphan_payload(&self, key: &str) -> Option<(FileRef, u16)> {
        self.inner.lock().orphan_payload(key)
    }
    /// Canonical namespace path. A symlink-free lookup may use the lexical
    /// fast path unless folding would discard a directory requirement.
    fn canon(&self, cwd: &str, raw: &str, follow: bool) -> Result<String, VfsError> {
        if Self::lexical(self.links.load(Ordering::Acquire), raw) {
            return VfsState::normalize_path(cwd, raw);
        }
        self.walk_links(cwd, raw, follow)
    }
    fn walk_links(&self, cwd: &str, raw: &str, follow: bool) -> Result<String, VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let st = self.inner.lock();
        Self::walk_locked(&st, mounts.as_deref(), cwd, raw, follow)
    }
    fn lexical(links: bool, raw: &str) -> bool {
        // Lexical folding cannot validate a prefix removed by `..`: e.g.
        // `absent/../existing` must fail before looking up `existing`.
        !links
            && !raw.ends_with('/')
            && !(raw.contains('.') && raw.split('/').any(|c| matches!(c, "." | "..")))
    }
    fn walk_locked(
        st: &VfsState,
        mounts: Option<&crate::mounts::MountTable>,
        cwd: &str,
        raw: &str,
        follow: bool,
    ) -> Result<String, VfsError> {
        use crate::pathwalk::{walk, Node, WalkError, MAXSYMLINKS, PATH_MAX};
        if raw.is_empty() {
            return Err(VfsError::NotFound);
        }
        let mut out = alloc::vec![0u8; PATH_MAX];
        let mut scratch = alloc::vec![0u8; PATH_MAX];
        let lookup = |p: &[u8]| -> Node<'_> {
            let Ok(p) = core::str::from_utf8(p) else {
                return Node::Missing;
            };
            let backing;
            let b = match &mounts {
                None => p,
                Some(m) => match st.resolve_mount(m, p) {
                    Ok(r) => {
                        backing = r.backing;
                        backing.as_str()
                    }
                    Err(_) => return Node::Missing,
                },
            };
            walk_node(st.lookup_entry(b), is_synthetic(b))
        };
        let w = walk(
            cwd.as_bytes(),
            raw.as_bytes(),
            follow,
            MAXSYMLINKS,
            lookup,
            &mut out,
            &mut scratch,
        )
        .map_err(|e| match e {
            WalkError::NotFound => VfsError::NotFound,
            WalkError::NotDir => VfsError::NotDir,
            WalkError::NameTooLong => VfsError::NameTooLong,
            WalkError::Loop => VfsError::Loop,
            WalkError::Invalid => VfsError::InvalidPath,
        })?;
        out.truncate(w.len);
        String::from_utf8(out).map_err(|_| VfsError::InvalidPath)
    }
    fn translate_locked(
        st: &VfsState,
        mounts: Option<&crate::mounts::MountTable>,
        norm: String,
        write: bool,
    ) -> Result<String, VfsError> {
        let Some(m) = mounts else {
            return Ok(norm);
        };
        let r = st.resolve_mount(m, &norm).map_err(|_| VfsError::NotFound)?;
        if write && r.flags & crate::mounts::MS_RDONLY != 0 {
            return Err(VfsError::ReadOnly);
        }
        Ok(r.backing)
    }
    /// True once this handle is in a mount namespace made by `unshare`.
    pub fn has_mount_ns(&self) -> bool {
        self.mounts.is_some()
    }
    /// `mkdir -p` of a backing path, bypassing the mount table (tmpfs store).
    pub fn mkdir_backing(&mut self, path: &str) -> Result<(), VfsError> {
        let mut st = self.inner.lock();
        let mut cur = String::new();
        for c in path.split('/').filter(|c| !c.is_empty()) {
            cur.push('/');
            cur.push_str(c);
            if !st.is_dir("/", &cur) {
                st.mkdir("/", &cur)?;
            }
        }
        Ok(())
    }
    /// Run `f` on this handle's mount table, creating a private one
    /// (copy of the identity namespace) on first use.
    pub fn with_mounts<R>(&mut self, f: impl FnOnce(&mut crate::mounts::MountTable) -> R) -> R {
        let m = self
            .mounts
            .get_or_insert_with(|| Arc::new(SpinLock::new(crate::mounts::MountTable::new())));
        let mut g = m.lock();
        f(&mut g)
    }
    /// Resolve a namespace path to `(backing, flags)` without touching files.
    pub fn resolve_mount(&self, cwd: &str, raw: &str) -> Result<crate::mounts::Resolved, i64> {
        let norm = VfsState::normalize_path(cwd, raw).map_err(|e| e.to_errno())?;
        match &self.mounts {
            None => Ok(crate::mounts::Resolved {
                backing: norm,
                flags: 0,
                kind: crate::mounts::Kind::Bind,
                mount: 1,
            }),
            Some(m) => {
                let m = m.lock();
                self.inner.lock().resolve_mount(&m, &norm)
            }
        }
    }
    /// `/proc/self/mountinfo` for this namespace.
    pub fn mountinfo(&self) -> String {
        let (mut s, targets) = match &self.mounts {
            None => (
                crate::mounts::MountTable::new().render_mountinfo(),
                Vec::new(),
            ),
            Some(m) => {
                let t = m.lock();
                let targets: Vec<String> = t
                    .mounts()
                    .iter()
                    .map(|m| String::from(m.target.as_str()))
                    .collect();
                (t.render_mountinfo(), targets)
            }
        };
        // The synthetic trees are always reachable, so list them as the
        // kernel mounts Linux shows (procfs, sysfs, cgroup2, devtmpfs)
        // unless the namespace mounted its own there.
        for (id, target, fs, opts) in [
            (0x7f01, "/proc", "proc", "rw,nosuid,nodev,noexec"),
            (0x7f02, "/sys", "sysfs", "rw,nosuid,nodev,noexec"),
            (
                0x7f03,
                "/sys/fs/cgroup",
                "cgroup2",
                "rw,nosuid,nodev,noexec",
            ),
            (0x7f04, "/dev", "devtmpfs", "rw,nosuid"),
        ] {
            if !targets.iter().any(|t| t == target) {
                let parent = if target == "/sys/fs/cgroup" {
                    0x7f02
                } else {
                    1
                };
                s.push_str(&alloc::format!(
                    "{id} {parent} 0:{id} / {target} {opts} - {fs} {fs} rw\n"
                ));
            }
        }
        s
    }
    /// `/proc/self/mounts` (fstab format) for this namespace.
    pub fn mounts_list(&self) -> String {
        match &self.mounts {
            None => crate::mounts::MountTable::new().render_mounts(),
            Some(m) => m.lock().render_mounts(),
        }
    }
    /// `unshare(CLONE_NEWNS)`: same files, private copy of the mount table.
    pub fn unshare_mounts(&self, lock: bool) -> Self {
        let t = match &self.mounts {
            None => crate::mounts::MountTable::new(),
            Some(m) => m.lock().clone(),
        };
        Self {
            inner: self.inner.clone(),
            mounts: Some(Arc::new(SpinLock::new(t.copy_for_new_ns(lock)))),
            userns: self.userns.clone(),
            links: self.links.clone(),
        }
    }
    /// Still in the initial user namespace (never `unshare(CLONE_NEWUSER)`)?
    pub fn in_initial_userns(&self) -> bool {
        self.userns.is_none()
    }
    /// `unshare(CLONE_NEWUSER)`: a fresh, unmapped user namespace.
    pub fn unshare_user(&mut self) {
        self.userns = Some(Arc::new(SpinLock::new(crate::userns::UserNs::new())));
    }
    /// Is `backing` a user-ns control file (`/proc/self/{uid,gid}_map`, `setgroups`)?
    pub fn is_ns_control(&self, cwd: &str, raw: &str) -> bool {
        self.xl(cwd, raw, false)
            .is_ok_and(|p| crate::userns::File::from_path(&p).is_some())
    }
    /// Apply a write to a user-ns control file. EPERM in the initial namespace.
    pub fn ns_control_write(&self, path: &str, offset: usize, data: &[u8]) -> Result<(), i64> {
        let p = self.xl("/", path, false).map_err(|e| e.to_errno())?;
        let f = crate::userns::File::from_path(&p).ok_or(-22i64)?;
        match &self.userns {
            None => Err(-1),
            Some(u) => u.lock().write(f, offset, data),
        }
    }
    /// `(uid, gid)` as seen inside this handle's user namespace.
    pub fn ids(&self) -> (u32, u32) {
        match &self.userns {
            None => (0, 0),
            Some(u) => {
                let u = u.lock();
                (u.uid(), u.gid())
            }
        }
    }
    /// Create a fresh empty CoW VFS with a writable delta quota (in bytes).
    pub fn new(max_delta_bytes: usize) -> Self {
        Self::wrap(VfsState::new(max_delta_bytes))
    }
    /// Another handle to this same namespace (shared, not copied).
    pub fn share(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            mounts: self.mounts.clone(),
            userns: self.userns.clone(),
            links: self.links.clone(),
        }
    }
    /// True if `other` is a handle to the same namespace.
    pub fn same_ns(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    pub fn normalize_path(cwd: &str, raw: &str) -> Result<String, VfsError> {
        VfsState::normalize_path(cwd, raw)
    }
    pub fn snapshot(&mut self) -> VfsSnapshot {
        // Stores through live shared file mappings are part of the files.
        for o in crate::linux_abi::shm_file::all_in(self) {
            // Legacy infallible snapshots remain best effort on copy failure.
            let _ = o.writeback_snapshot();
        }
        self.namespace_snapshot()
    }
    fn namespace_snapshot(&self) -> VfsSnapshot {
        let mut snap = self.inner.lock().snapshot();
        snap.custom_namespace = self.mounts.is_some() || self.userns.is_some();
        snap
    }
    /// Live freeze must not seal a layer with stale mapped-file bytes.
    pub(crate) fn try_snapshot(&mut self) -> Option<VfsSnapshot> {
        let objects = crate::linux_abi::shm_file::all_in(self);
        self.snapshot_with_writeback(objects.iter().map(|o| o.writeback_snapshot()))
    }

    fn snapshot_with_writeback(
        &mut self,
        mut results: impl Iterator<Item = bool>,
    ) -> Option<VfsSnapshot> {
        if !results.all(|ok| ok) {
            return None;
        }
        Some(self.namespace_snapshot())
    }
    /// `st_ino`/`d_ino` of an already-canonical namespace path: stable
    /// across stats, shared by hard links, carried across rename.
    pub fn ino(&self, norm: &str) -> u64 {
        if norm.starts_with(HANDLE_PREFIX) {
            let g = self.inner.lock();
            return g
                .resolve_handle(norm)
                .map_or_else(|_| path_ino(norm), |p| g.ino(&p));
        }
        match self.backing_guard(norm) {
            Ok((g, p)) => g.ino(&p),
            Err(_) => path_ino(norm),
        }
    }
    /// `st_nlink` of a regular file at an already-canonical path.
    pub fn nlink(&self, norm: &str) -> u64 {
        if norm.starts_with(HANDLE_PREFIX) {
            let g = self.inner.lock();
            return g.resolve_handle(norm).map_or(1, |p| g.nlink(&p));
        }
        match self.backing_guard(norm) {
            Ok((g, p)) => g.nlink(&p),
            Err(_) => 1,
        }
    }
    /// `link(old, new)`: a second name for the same inode. Writes through
    /// either name are visible through both; `old` is not followed (Linux
    /// `link` without AT_SYMLINK_FOLLOW).
    pub fn link(&mut self, cwd: &str, old: &str, new: &str, follow: bool) -> Result<(), VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut g = self.inner.lock();
        let n = Self::path_locked(&g, mounts.as_deref(), cwd, new, true, false)?;
        let o = Self::path_locked(&g, mounts.as_deref(), cwd, old, false, follow)?;
        g.link("/", &o, &n)
    }
    pub fn fork(&mut self) -> Self {
        let s = self.inner.lock().fork();
        let mut v = Self::wrap(s);
        v.mounts = self
            .mounts
            .as_ref()
            .map(|m| Arc::new(SpinLock::new(m.lock().clone())));
        v.userns = self
            .userns
            .as_ref()
            .map(|u| Arc::new(SpinLock::new(u.lock().clone())));
        v
    }
    pub fn fork_from(&self, snap: &VfsSnapshot) -> Self {
        let s = self.inner.lock().fork_from(snap);
        let mut v = Self::wrap(s);
        v.mounts = self
            .mounts
            .as_ref()
            .map(|m| Arc::new(SpinLock::new(m.lock().clone())));
        v.userns = self
            .userns
            .as_ref()
            .map(|u| Arc::new(SpinLock::new(u.lock().clone())));
        v
    }
    pub fn rollback(&mut self, snap: &VfsSnapshot) {
        let _cost = hal::cost::scope(hal::cost::OP_ROLLBACK);
        let mut s = self.inner.lock();
        s.rollback(snap);
        self.links.store(s.links, Ordering::Release);
    }
    pub fn reset_diff_baseline(&mut self) -> VfsSnapshot {
        self.inner.lock().reset_diff_baseline()
    }
    /// See [`VfsState::compact`].
    pub fn compact(&self) -> usize {
        self.inner.lock().compact()
    }
    pub fn format_proc_vfs_diff(&self) -> String {
        self.inner.lock().format_proc_vfs_diff()
    }
    pub fn mkdir(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, true, false)?;
        g.mkdir("/", &p)
    }
    pub fn mkdir_mode(&mut self, cwd: &str, raw: &str, mode: u16) -> Result<(), VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, true, false)?;
        g.mkdir_mode("/", &p, mode)
    }
    pub fn st_mode(&self, cwd: &str, raw: &str) -> Result<u32, VfsError> {
        let (mut g, p) = self.xg(cwd, raw, false)?;
        g.st_mode("/", &p)
    }
    /// True once a symlink exists in this namespace (slow path active).
    pub fn has_links(&self) -> bool {
        self.links.load(Ordering::Acquire)
    }
    /// Canonical namespace path of `cwd` + `raw` (links followed except a
    /// final one when `follow` is false): what an fd opened there names.
    pub fn resolve_path(&self, cwd: &str, raw: &str, follow: bool) -> Result<String, VfsError> {
        self.canon(cwd, raw, follow)
    }
    /// `lstat` mode: a final symlink is reported as `S_IFLNK | 0777`.
    pub fn lst_mode(&self, cwd: &str, raw: &str) -> Result<u32, VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, false, false)?;
        g.st_mode("/", &p)
    }
    /// `symlink(target, cwd + raw)`: EEXIST if the name exists (a final
    /// link is not followed), ENOENT for an empty target or missing parent.
    pub fn symlink(&mut self, target: &[u8], cwd: &str, raw: &str) -> Result<(), VfsError> {
        if target.is_empty() || raw.is_empty() {
            return Err(VfsError::NotFound);
        }
        if target.len() >= crate::pathwalk::PATH_MAX {
            return Err(VfsError::NameTooLong);
        }
        let (mut s, p) = self.xg_at(cwd, raw, true, false)?;
        let r = s.symlink("/", &p, target);
        self.links.store(s.links, Ordering::Release);
        r
    }
    /// `readlink`: the target of a final symlink; EINVAL for a non-link.
    pub fn readlink(&self, cwd: &str, raw: &str) -> Result<LinkTarget, VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, false, false)?;
        g.readlink(&p)
    }
    pub fn check_write_quota(&self, cwd: &str, raw: &str, len: usize) -> Result<(), VfsError> {
        let (mut g, p) = self.xg(cwd, raw, true)?;
        g.check_write_quota("/", &p, len)
    }
    pub fn write_file(&mut self, cwd: &str, raw: &str, data: &[u8]) -> Result<(), VfsError> {
        let unpriv = self.lacks_fsetid();
        let (mut s, p) = self.xg(cwd, raw, true)?;
        if crate::userns::File::from_path(&p).is_some() {
            return Ok(()); // content goes through `ns_control_write`
        }
        s.write_file("/", &p, data)?;
        s.kill_suid(&p, unpriv);
        Ok(())
    }
    /// Publish a partial write against the current inode image. Keep the shared
    /// namespace locked from fd resolution through copy-up and publication so
    /// another writer cannot replace the image between those operations.
    pub fn write_range(
        &mut self,
        cwd: &str,
        path: &str,
        offset: usize,
        bytes: &[u8],
    ) -> Result<(), VfsError> {
        self.write_range_at(cwd, path, Some(offset), bytes)
            .map(|_| ())
    }

    /// Select EOF and publish the entire write under the same namespace lock.
    /// Returns the starting offset, including for an empty append.
    pub fn append_range(&mut self, cwd: &str, path: &str, bytes: &[u8]) -> Result<usize, VfsError> {
        self.write_range_at(cwd, path, None, bytes)
    }

    fn write_range_at(
        &mut self,
        cwd: &str,
        path: &str,
        offset: Option<usize>,
        bytes: &[u8],
    ) -> Result<usize, VfsError> {
        let unpriv = self.lacks_fsetid();
        let (mut s, p) = self.xg(cwd, path, true)?;
        if (bytes.is_empty() && offset.is_some()) || crate::userns::File::from_path(&p).is_some() {
            return Ok(offset.unwrap_or(0));
        }
        if p == "/proc/self/vfs_diff" {
            if !bytes.is_empty() {
                s.reset_diff_baseline();
            }
            return Ok(offset.unwrap_or(0));
        }
        // Charge the replacement against the alias that already owns the
        // bytes, not both names until sync_links releases the old charge.
        let p = s.payload_charge_path(p);
        let len = match s.lookup_entry(&p) {
            Some(OverlayEntry::File(f, _)) => f.len(),
            Some(OverlayEntry::Lazy(f, _)) => {
                usize::try_from(f.size).map_err(|_| VfsError::QuotaExceeded)?
            }
            Some(OverlayEntry::Dir(_)) => return Err(VfsError::IsDir),
            Some(OverlayEntry::Socket(..)) => return Err(VfsError::IsSocket),
            Some(OverlayEntry::Symlink(_)) => return Err(VfsError::Loop),
            Some(OverlayEntry::Whiteout) | None => {
                s.check_ancestors(&p)?;
                0
            }
        };
        let offset = offset.unwrap_or(len);
        if bytes.is_empty() {
            return Ok(offset);
        }
        let end = offset
            .checked_add(bytes.len())
            .ok_or(VfsError::InvalidPath)?;
        s.check_write_quota("/", &p, end.max(len))?;
        let mut image = match s.lookup_entry(&p) {
            Some(OverlayEntry::File(f, _)) => FileData::clone(f),
            Some(OverlayEntry::Lazy(f, _)) => {
                FileData::clone(crate::lazyfs::load(f).map_err(|()| VfsError::Io)?.as_ref())
            }
            _ => FileData::new(),
        };
        image
            .write_at(offset, bytes)
            .ok_or(VfsError::QuotaExceeded)?;
        s.write_file_arc("/", &p, Arc::new(image))?;
        s.kill_suid(&p, unpriv);
        Ok(offset)
    }
    pub fn write_file_arc(&mut self, cwd: &str, raw: &str, data: FileRef) -> Result<(), VfsError> {
        let unpriv = self.lacks_fsetid();
        let (mut s, p) = self.xg(cwd, raw, true)?;
        if crate::userns::File::from_path(&p).is_some() {
            return Ok(()); // content goes through `ns_control_write`
        }
        s.write_file_arc("/", &p, data)?;
        s.kill_suid(&p, unpriv);
        Ok(())
    }
    /// Linux `capable_wrt_inode_uidgid(CAP_FSETID)`: tenant processes are
    /// kernel uid 0 of their tenant and hold every capability until a user
    /// namespace maps that uid to a non-root inside id (bwrap's `--uid N`:
    /// execve as non-root drops the effective set), or leaves it unmapped
    /// (inode owner not mapped). Only then do writes strip setuid/setgid.
    fn lacks_fsetid(&self) -> bool {
        self.userns.as_ref().is_some_and(|n| n.lock().uid() != 0)
    }
    pub fn write_file_mode(
        &mut self,
        cwd: &str,
        raw: &str,
        data: &[u8],
        mode: u16,
    ) -> Result<(), VfsError> {
        let (mut g, p) = self.xg(cwd, raw, true)?;
        g.write_file_mode("/", &p, data, mode)
    }
    /// Mount a lazy NVMe rootfs file at backing `path` (M-lazy-1).
    pub fn insert_lazy(
        &mut self,
        path: &str,
        file: Arc<crate::lazyfs::LazyFile>,
        mode: u16,
    ) -> Result<(), VfsError> {
        self.inner.lock().insert_lazy(path, file, mode)
    }
    pub fn file_mode(&self, cwd: &str, raw: &str) -> Result<u16, VfsError> {
        let (mut g, p) = self.xg(cwd, raw, false)?;
        g.file_mode("/", &p)
    }
    pub fn chmod(&mut self, cwd: &str, raw: &str, mode: u16) -> Result<(), VfsError> {
        let (mut g, p) = self.xg(cwd, raw, true)?;
        g.chmod("/", &p, mode)
    }
    pub fn read_file(&self, cwd: &str, raw: &str) -> Result<FileRef, VfsError> {
        if raw.starts_with(HANDLE_PREFIX) {
            let (g, p) = self.xg(cwd, raw, false)?;
            return g.read_file("/", &p);
        }
        let (g, p) = self.xg(cwd, raw, false)?;
        if let Some(f) = crate::userns::File::from_path(&p) {
            drop(g);
            let text = match &self.userns {
                None => crate::userns::render_initial(f),
                Some(u) => u.lock().render(f),
            };
            return FileData::from_bytes(text.as_bytes())
                .map(Arc::new)
                .ok_or(VfsError::QuotaExceeded);
        }
        if matches!(
            p.as_str(),
            "/proc/self/mountinfo"
                | "/proc/thread-self/mountinfo"
                | "/proc/self/mounts"
                | "/proc/mounts"
        ) {
            drop(g);
            let text = if p.ends_with("mountinfo") {
                self.mountinfo()
            } else {
                self.mounts_list()
            };
            return FileData::from_bytes(text.as_bytes())
                .map(Arc::new)
                .ok_or(VfsError::QuotaExceeded);
        }
        g.read_file("/", &p)
    }
    pub fn rmdir(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, true, false)?;
        g.rmdir("/", &p)
    }
    pub fn unlink(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, true, false)?;
        g.unlink("/", &p)
    }
    pub fn rename(
        &mut self,
        cwd: &str,
        old: &str,
        new: &str,
        noreplace: bool,
    ) -> Result<(), VfsError> {
        self.with_rename_paths(cwd, old, new, |st, src, dst| {
            st.rename("/", src, dst, noreplace)
        })
    }
    fn with_rename_paths(
        &self,
        cwd: &str,
        old: &str,
        new: &str,
        commit: impl FnOnce(&mut VfsState, &str, &str) -> Result<(), VfsError>,
    ) -> Result<(), VfsError> {
        if old.is_empty() || new.is_empty() {
            return Err(VfsError::NotFound);
        }
        // Keep both namespace views stable through the mutation, mounts first.
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut st = self.inner.lock();
        let canon = |raw: &str| {
            if Self::lexical(st.links, raw) {
                VfsState::normalize_path(cwd, raw)
            } else {
                Self::walk_locked(&st, mounts.as_deref(), cwd, raw, false)
            }
        };
        let (mut a, mut b) = (canon(old)?, canon(new)?);
        if let Some(m) = &mounts {
            let src = st.resolve_mount(m, &a).map_err(|_| VfsError::NotFound)?;
            let dst = st.resolve_mount(m, &b).map_err(|_| VfsError::NotFound)?;
            if src.mount != dst.mount {
                return Err(VfsError::CrossDevice);
            }
            if src.flags & crate::mounts::MS_RDONLY != 0 {
                return Err(VfsError::ReadOnly);
            }
            (a, b) = (src.backing, dst.backing);
        }
        commit(&mut st, &a, &b)
    }
    pub fn is_dir(&self, cwd: &str, raw: &str) -> bool {
        let Ok((g, p)) = self.xg(cwd, raw, false) else {
            return false;
        };
        is_proc_ns_dir(&p) || g.is_dir("/", &p)
    }
    pub fn mksock(&mut self, cwd: &str, raw: &str, id: u64) -> Result<(), VfsError> {
        let (mut g, p) = self.xg_at(cwd, raw, true, false)?;
        g.mksock("/", &p, id)
    }
    pub fn socket_id(&self, cwd: &str, raw: &str) -> Result<Option<u64>, VfsError> {
        let (mut g, p) = self.xg(cwd, raw, false)?;
        g.socket_id("/", &p)
    }
    /// stat fast path: every `stat` field of an ordinary VFS inode from ONE
    /// path resolve (the same proved walk as `xl`) and ONE state lock,
    /// instead of separate `is_dir`/`socket_id`/`read_file`/`st_mode`/
    /// `nlink`/`ino` resolves. `None`: not an ordinary inode (fd handle,
    /// trailing slash, /proc, /sys, /dev, userns or mount pseudo files,
    /// symlink, missing name or any error); callers use the per-field path,
    /// which keeps every errno and pseudo-file answer unchanged.
    /// `ino`/`nlink` are looked up at the lexical name exactly like
    /// [`CowVfs::ino`]/[`CowVfs::nlink`] (see `stat_node_matches_fields`).
    pub fn stat_node(&self, cwd: &str, raw: &str) -> Option<NodeView> {
        if raw.starts_with(HANDLE_PREFIX) {
            return self.stat_handle(raw);
        }
        if raw.ends_with('/') || raw.is_empty() {
            return None;
        }
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let g = self.inner.lock();
        let p = Self::path_locked(&g, mounts.as_deref(), cwd, raw, false, true).ok()?;
        if p.starts_with("/proc/")
            || p.starts_with("/sys/")
            || p.starts_with("/dev/")
            || p == "/proc"
            || crate::userns::File::from_path(&p).is_some()
        {
            return None;
        }
        // `ino`/`nlink` key: the lexical name's backing path (what
        // `CowVfs::ino(normalize(cwd, raw))` uses), which differs from the
        // walked `p` only when links exist.
        let key = if self.has_links() {
            Some(
                Self::translate_locked(
                    &g,
                    mounts.as_deref(),
                    VfsState::normalize_path(cwd, raw).ok()?,
                    false,
                )
                .ok()?,
            )
        } else {
            None
        };
        let (is_dir, is_sock, len, mode) = match g.lookup_entry(&p)? {
            OverlayEntry::File(d, m) => (false, false, d.len() as u64, 0o100000 | u32::from(*m)),
            OverlayEntry::Lazy(f, m) => (false, false, f.size, 0o100000 | u32::from(*m)),
            OverlayEntry::Dir(m) => (true, false, 4096, 0o040000 | u32::from(*m)),
            OverlayEntry::Socket(_, m) => (false, true, 0, 0o140000 | u32::from(*m)),
            OverlayEntry::Symlink(_) | OverlayEntry::Whiteout => return None,
        };
        let k = key.as_deref().unwrap_or(&p);
        Some(NodeView {
            is_dir,
            is_sock,
            len,
            mode,
            nlink: g.nlink(k),
            ino: g.ino(k),
        })
    }
    /// [`stat_node`](Self::stat_node) of an fd handle key (K-p2 fstat fast
    /// path): one lock, no path resolution, no heap allocation. The
    /// handle's current name is already a backing path (or an orphan key).
    fn stat_handle(&self, key: &str) -> Option<NodeView> {
        let g = self.inner.lock();
        let o = g.open.opens.get(&key_ino(key, HANDLE_PREFIX)?)?;
        let n = o.name.as_str();
        let e = if n.starts_with(ORPHAN_PREFIX) {
            g.open.orphans.get(n)?
        } else {
            g.lookup_entry(n)?
        };
        let (len, mode) = match e {
            OverlayEntry::File(d, m) => (d.len() as u64, 0o100000 | u32::from(*m)),
            OverlayEntry::Lazy(f, m) => (f.size, 0o100000 | u32::from(*m)),
            _ => return None,
        };
        Some(NodeView {
            is_dir: false,
            is_sock: false,
            len,
            mode,
            nlink: g.nlink(n),
            ino: g.ino(n),
        })
    }
    pub fn delta_bytes(&self) -> usize {
        self.inner.lock().delta_bytes()
    }
    pub fn usage(&self) -> VfsUsage {
        let mut s = self.inner.lock();
        s.reap();
        s.usage()
    }
    pub fn set_max_inodes(&mut self, max: usize) {
        self.inner.lock().set_max_inodes(max)
    }
    pub fn truncate_file(&mut self, cwd: &str, raw: &str, new_len: usize) -> Result<(), VfsError> {
        let unpriv = self.lacks_fsetid();
        let (mut s, p) = self.xg(cwd, raw, true)?;
        if crate::userns::File::from_path(&p).is_some() {
            return Ok(()); // content goes through `ns_control_write`
        }
        s.truncate_file("/", &p, new_len)?;
        s.kill_suid(&p, unpriv);
        Ok(())
    }
    pub fn diff_since(&self, base_snap: &VfsSnapshot) -> Vec<VfsDiffEntry> {
        self.inner.lock().diff_since(base_snap)
    }
    pub fn dirty_paths_since(&self, base_snap: &VfsSnapshot) -> Vec<String> {
        self.inner.lock().dirty_paths_since(base_snap)
    }
    pub fn list_dir(&self, cwd: &str, raw: &str) -> Result<Vec<String>, VfsError> {
        let (mut g, p) = self.xg(cwd, raw, false)?;
        g.list_dir("/", &p)
    }
}

#[derive(Debug)]
struct VfsState {
    retention: Arc<crate::retained_vfs::RetentionLedger>,
    // Trusted rootfs boundary, independent of the user-resettable diff baseline.
    portable_base: Option<Arc<VfsLayer>>,
    base: Option<Arc<VfsLayer>>,
    overlay: BTreeMap<String, OverlayEntry>,
    // Live payloads charged to this sandbox, including across snapshot boundaries.
    // Every name this sandbox created (files, directories, sockets; 0 bytes
    // for non-files) has an entry, so `charges.len()` is its inode count,
    // bounded by `max_inodes` like tmpfs `nr_inodes` (ENOSPC).
    /// Persistent (HAMT) so a snapshot captures them in O(1) and the first
    /// write after it path-copies O(1) nodes (rollback restores them).
    charges: Charges,
    delta_bytes: usize,
    max_delta_bytes: usize,
    max_inodes: usize,
    diff_baseline: Option<VfsSnapshot>,
    /// Baseline entries of paths whose baseline layer [`Self::compact`]
    /// folded away (`None`: absent at the baseline). They take precedence
    /// over `diff_baseline.layer` lookups, so `/proc/self/vfs_diff` reports
    /// the same changes after a DROP as before. Cleared with the baseline.
    diff_folded: BTreeMap<String, Option<OverlayEntry>>,
    /// Sticky: a symlink was ever created in this tree (or its base).
    /// While false, path resolution keeps the lexical fast path.
    links: bool,
    /// `st_ino` overrides. Invariant: a path's default hash is only ever
    /// held by another name if this path has an entry here (rename leaves a
    /// fresh tombstone, link pins the source, unlink of a pinned name
    /// re-freshens it), so no two live names collide.
    inos: Inos,
    /// Open-file identity: inodes some fd holds open, by `st_ino`. An fd
    /// names its file by the handle key `/\0i/<ino>`, resolved here to a
    /// current name, so rename and unlink do not detach it from its data.
    /// Payloads of unlinked files still open (`/\0o/<ino>` keys) live there
    /// too: readable, writable and charged until the last fd closes. `Arc`
    /// so a snapshot carries them in O(1) for its frozen fds.
    open: Arc<OpenTable>,
}

#[derive(Debug, Clone, Default)]
struct OpenTable {
    opens: BTreeMap<u64, OpenIno>,
    orphans: BTreeMap<String, OverlayEntry>,
}

/// Keeps an open file description's inode alive (held by the fd layer).
#[derive(Debug, Default)]
pub struct OpenToken;

#[derive(Debug, Clone)]
struct OpenIno {
    /// Backing path that names the inode, or its orphan key.
    name: String,
    /// The last name it had (`/proc/self/fd` readlink of a deleted file).
    last: String,
    /// The name it was first opened by: a rollback finds the inode there
    /// again if the restored tree still has it (renamed since).
    born: String,
    refs: Vec<alloc::sync::Weak<OpenToken>>,
    /// An `O_TMPFILE` (without `O_EXCL`) never linked yet: `linkat` may
    /// give it a name (Linux `I_LINKABLE`).
    linkable: bool,
}

/// Prefix of fd handle keys. NUL never occurs in user paths, so the keys
/// cannot be forged by a path argument.
pub const HANDLE_PREFIX: &str = "/\0i/";
const ORPHAN_PREFIX: &str = "/\0o/";

fn key_ino(key: &str, prefix: &str) -> Option<u64> {
    key.strip_prefix(prefix)?.parse().ok()
}

/// The inode number an fd handle key names.
pub fn handle_ino(key: &str) -> Option<u64> {
    key_ino(key, HANDLE_PREFIX)
}

/// A sandbox's CoW delta usage against its quotas (`statfs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsUsage {
    pub bytes: usize,
    pub max_bytes: usize,
    pub inodes: usize,
    pub max_inodes: usize,
}

/// Default per-sandbox inode ceiling: bounds the overlay's kernel heap even
/// for zero-byte files, directories and sockets, which the byte quota misses.
pub const DEFAULT_MAX_INODES: usize = 65536;

impl VfsState {
    /// Create a fresh empty CoW VFS with a writable delta quota (in bytes).
    pub fn new(max_delta_bytes: usize) -> Self {
        let mut vfs = Self {
            retention: Arc::new(crate::retained_vfs::RetentionLedger::new(
                max_delta_bytes as u64,
                max_delta_bytes as u64,
            )),
            portable_base: None,
            base: None,
            overlay: BTreeMap::new(),
            charges: Charges::default(),
            delta_bytes: 0,
            max_delta_bytes,
            max_inodes: DEFAULT_MAX_INODES,
            diff_baseline: None,
            diff_folded: BTreeMap::new(),
            links: false,
            inos: Inos::default(),
            open: Arc::default(),
        };
        vfs.overlay
            .insert(String::from("/"), OverlayEntry::Dir(0o755));
        vfs.overlay
            .insert(String::from("/dev"), OverlayEntry::Dir(0o755));
        vfs.overlay
            .insert(String::from("/proc"), OverlayEntry::Dir(0o755));
        vfs.overlay
            .insert(String::from("/tmp"), OverlayEntry::Dir(0o755));
        vfs.overlay
            .insert(String::from("/workspace"), OverlayEntry::Dir(0o755));
        let init_snap = vfs.snapshot();
        vfs.portable_base = init_snap.layer.clone();
        vfs.diff_baseline = Some(init_snap);
        vfs
    }

    /// Normalize a path relative to `cwd`, strictly clamping `..` at `/`.
    /// Guarantees the resolved path always starts with `/` and can never escape root.
    ///
    /// Linux errno parity: an empty path is ENOENT and any component longer
    /// than `NAME_MAX` is ENAMETOOLONG, even if a later `..` would cancel it.
    pub fn normalize_path(cwd: &str, raw: &str) -> Result<String, VfsError> {
        // Kernel-internal handle and orphan keys (never from user paths:
        // those cannot contain NUL) are already canonical.
        if raw.starts_with("/\0") {
            return Ok(String::from(raw));
        }
        let mut out = alloc::vec![0u8; cwd.len() + raw.len() + 2];
        let n = normalize_bytes(cwd.as_bytes(), raw.as_bytes(), &mut out)?;
        out.truncate(n);
        // Only whole `/`-delimited components of valid UTF-8 were copied.
        String::from_utf8(out).map_err(|_| VfsError::InvalidPath)
    }

    /// `path` in the merged view of `cur` and its ancestors: one index
    /// lookup, independent of layer depth (equals [`Self::lookup_walk`],
    /// test `vfs_index_equals_layer_walk`).
    fn lookup_in_layer<'a>(cur: Option<&'a VfsLayer>, path: &str) -> Option<&'a OverlayEntry> {
        cur.and_then(|l| l.index.get(path))
    }

    /// Reference semantics of [`Self::lookup_in_layer`]: newest layer first,
    /// a whiteout hides older layers. Cost grows with layer depth.
    #[cfg(test)]
    fn lookup_walk<'a>(mut cur: Option<&'a VfsLayer>, path: &str) -> Option<&'a OverlayEntry> {
        use crate::vfs_index_merge::{walk_step, WalkStep};
        while let Some(layer) = cur {
            let e = layer.entries.get(path);
            match walk_step(e.is_some(), matches!(e, Some(OverlayEntry::Whiteout))) {
                WalkStep::Below => cur = layer.parent.as_deref(),
                WalkStep::Hidden => return None,
                WalkStep::Found => return e,
            }
        }
        None
    }

    fn lookup_entry(&self, path: &str) -> Option<&OverlayEntry> {
        crate::stats::add(crate::stats::Ctr::VfsLookups, 1);
        if path.starts_with(ORPHAN_PREFIX) {
            return self.open.orphans.get(path);
        }
        // The overlay-vs-layers decision is Verus-proved to refine a POSIX
        // namespace (`overlay_step`).
        let e = self.overlay.get(path);
        let slot = match e {
            None => Slot::Absent,
            Some(OverlayEntry::Whiteout) => Slot::Whiteout,
            Some(_) => Slot::Present,
        };
        match visible(slot) {
            Source::Overlay => e,
            Source::Hidden => None,
            Source::Base => Self::lookup_in_layer(self.base.as_deref(), path),
        }
    }

    /// Freeze the current mutable overlay into an immutable `VfsSnapshot`:
    /// O(1) in data size, O(changed paths) to extend the merged index.
    pub fn snapshot(&mut self) -> VfsSnapshot {
        if !self.overlay.is_empty() {
            let entries = core::mem::take(&mut self.overlay);
            let parent = self.base.take();
            // Path-copy only this layer's changes into the parent's merged
            // index: O(|overlay|), the parent index is shared.
            let mut index = parent.as_ref().map(|p| p.index.clone()).unwrap_or_default();
            // Verus `vfs_index_merge::lemma_index_refines_walk`: folding
            // `index_edit` over layers equals the walk, for any depth.
            use crate::vfs_index_merge::{index_edit, IndexEdit};
            for (k, e) in &entries {
                match index_edit(matches!(e, OverlayEntry::Whiteout)) {
                    IndexEdit::Remove => index.remove(k),
                    IndexEdit::Insert => index.insert(k, e.clone()),
                }
            }
            let layer = Arc::new(VfsLayer {
                parent,
                entries,
                index,
            });
            self.base = Some(layer);
        }
        VfsSnapshot {
            portable_base: self.portable_base.clone(),
            custom_namespace: false,
            layer: self.base.clone(),
            links: self.links,
            inos: self.inos.clone(),
            open: self.open.clone(),
            charges: self.charges.clone(),
            delta_bytes: self.delta_bytes,
        }
    }

    /// Fold frozen layers nothing else references back into the overlay
    /// (newest first, stopping at the first shared one), so a dropped
    /// snapshot's layer stops pinning files the namespace has since deleted
    /// or overwritten. The merged view, charges and inode numbers are
    /// unchanged: overlay entries win over the folded layer's, and a
    /// whiteout is kept only while an older layer still has its path.
    ///
    /// A layer held only by this namespace and its `/proc/self/vfs_diff`
    /// baseline (a rollback target since dropped) folds too: the baseline
    /// moves to the layer's parent and the baseline entries of the paths
    /// the fold touches are kept in `diff_folded` (`Arc` clones, no bytes
    /// copied or hashed), so the reported diff is unchanged.
    ///
    /// Cost (K-b3): O(sum over folded layers of (layer entries + overlay
    /// entries)) map operations, independent of file bytes and of untouched
    /// workspace files. Returns layers folded.
    pub fn compact(&mut self) -> usize {
        self.compact_counted().0
    }

    /// [`Self::compact`] and its work: entries visited.
    fn compact_counted(&mut self) -> (usize, usize) {
        let (mut folded, mut work) = (0, 0);
        while let Some(layer) = self.base.take() {
            let baseline_only = Arc::strong_count(&layer) == 2
                && self
                    .diff_baseline
                    .as_ref()
                    .and_then(|b| b.layer.as_ref())
                    .is_some_and(|b| Arc::ptr_eq(b, &layer));
            if baseline_only {
                for k in layer.entries.keys().chain(self.overlay.keys()) {
                    work += 1;
                    if !self.diff_folded.contains_key(k) {
                        let prev = Self::lookup_in_layer(Some(&layer), k).cloned();
                        self.diff_folded.insert(k.clone(), prev);
                    }
                }
                let b = self.diff_baseline.as_mut().expect("checked");
                b.layer = layer.parent.clone();
            }
            let layer = match Arc::try_unwrap(layer) {
                Ok(l) => l,
                Err(shared) => {
                    self.base = Some(shared);
                    break;
                }
            };
            let VfsLayer {
                parent,
                mut entries,
                index: _,
            } = layer;
            work += entries.len() + self.overlay.len();
            entries.append(&mut self.overlay);
            self.base = parent;
            let below = self.base.as_deref();
            entries.retain(|k, e| {
                !matches!(e, OverlayEntry::Whiteout) || Self::lookup_in_layer(below, k).is_some()
            });
            self.overlay = entries;
            folded += 1;
        }
        (folded, work)
    }

    /// Fork an independent CoW sandbox from the current state in O(1) (zero file copying).
    pub fn fork(&mut self) -> Self {
        let snap = self.snapshot();
        Self {
            retention: self.retention.clone(),
            portable_base: snap.portable_base.clone(),
            base: snap.layer.clone(),
            overlay: BTreeMap::new(),
            charges: Charges::default(),
            delta_bytes: 0,
            max_delta_bytes: self.max_delta_bytes,
            max_inodes: self.max_inodes,
            links: self.links,
            inos: snap.inos.clone(),
            diff_baseline: Some(snap.without_open()),
            diff_folded: BTreeMap::new(),
            // A VFS-only fork: no fd comes along, so neither do open
            // inodes or orphans (snapshot thaw uses `fork_from`).
            open: Arc::default(),
        }
    }

    /// A new independent namespace starting at `snap`, with this namespace's
    /// delta quota, in O(1) (snapshot thaw: one namespace per clone).
    pub fn fork_from(&self, snap: &VfsSnapshot) -> Self {
        Self {
            retention: self.retention.clone(),
            portable_base: snap.portable_base.clone(),
            base: snap.layer.clone(),
            overlay: BTreeMap::new(),
            charges: Charges::default(),
            delta_bytes: 0,
            max_delta_bytes: self.max_delta_bytes,
            max_inodes: self.max_inodes,
            diff_baseline: Some(snap.without_open()),
            diff_folded: BTreeMap::new(),
            links: snap.links,
            inos: snap.inos.clone(),
            open: Arc::default(),
        }
        .with_orphans_of(snap)
    }

    /// Take over `snap`'s open inodes (its fds were cloned with it) and its
    /// orphans, sharing their payloads (O(1) each) and charging them here.
    fn with_orphans_of(mut self, snap: &VfsSnapshot) -> Self {
        self.open = snap.open.clone();
        // Liveness is per namespace: the clones' fds re-register
        // (`rehold`); inodes none of them holds go at the next sweep.
        for o in Arc::make_mut(&mut self.open).opens.values_mut() {
            o.refs.clear();
        }
        for (k, e) in &snap.open.orphans {
            let c = match e {
                OverlayEntry::File(d, _) => d.len(),
                _ => 0,
            };
            self.charges.insert(k.clone(), c);
            self.delta_bytes += c;
        }
        self
    }

    /// Roll back this sandbox to an earlier `VfsSnapshot` in O(1).
    pub fn rollback(&mut self, snap: &VfsSnapshot) {
        let _ = self.rollback_counted(snap);
    }

    /// [`rollback`](Self::rollback) returning a ghost work counter: the
    /// table entries it visits. K-b3 cost contract (tested, mutant-killed in
    /// `rollback_work_independent_of_workspace`):
    /// `work <= |snap orphans| + sum over open fds of (2 + |names(ino)| +
    /// |by_path^-1(ino)|)`, i.e. O(open fds + snapshot orphans), with no
    /// term in workspace bytes, files, layers or renamed-path count.
    fn rollback_counted(&mut self, snap: &VfsSnapshot) -> usize {
        let mut work = Tally::new();
        self.sweep();
        // Every open inode's payload as it is now: an fd whose inode the
        // rollback takes away keeps it (as an unlinked file would).
        let held: Vec<(u64, OverlayEntry)> = self
            .open
            .opens
            .iter()
            .filter_map(|(&ino, o)| {
                let e = if o.name.starts_with(ORPHAN_PREFIX) {
                    self.open.orphans.get(&o.name)
                } else {
                    self.lookup_entry(&o.name)
                };
                match e {
                    Some(e @ (OverlayEntry::File(..) | OverlayEntry::Lazy(..))) => {
                        Some((ino, e.clone()))
                    }
                    _ => None,
                }
            })
            .collect();
        self.portable_base = snap.portable_base.clone();
        self.base = snap.layer.clone();
        self.overlay.clear();
        // The snapshot's own charges come back with its payloads; its
        // orphans do not (held fds re-orphan below, charged afresh).
        self.charges = snap.charges.clone();
        self.delta_bytes = snap.delta_bytes;
        // The snapshot's orphans are its own keys: O(orphans), never a scan.
        for k in snap.open.orphans.keys() {
            work.step();
            self.delta_bytes -= self.charges.remove(k).unwrap_or(0);
        }
        self.diff_baseline = Some(snap.without_open());
        self.diff_folded.clear();
        self.links = snap.links;
        self.inos = snap.inos.clone();
        // Decided by identity, not by name: an fd stays on its name only if
        // the restored tree has a file there with the same inode number;
        // otherwise it holds an orphan of the pre-rollback payload (charged
        // unconditionally: rollback cannot fail, later writes see the quota).
        // One `begin`/`rehome`/`finish` per held fd, in order (Verus-proved
        // `Tally::rehome_all`): no other loop charges or does rollback work.
        let n_held = held.len();
        let mut fds = Rehoming {
            v: self,
            held,
            cur: 0,
            cands: Vec::new(),
            orphans: BTreeMap::new(),
            charges: Vec::new(),
        };
        work.rehome_all(n_held, &mut fds);
        let Rehoming {
            orphans, charges, ..
        } = fds;
        let t = Arc::make_mut(&mut self.open);
        t.orphans = orphans;
        // Open inodes with no payload (directories) keep their names.
        for (key, len) in charges {
            self.charges.insert(key, len);
            self.delta_bytes += len;
        }
        work.work()
    }

    /// `st_ino` of the normalized path `norm`.
    pub fn ino(&self, norm: &str) -> u64 {
        if let Some(ino) = key_ino(norm, ORPHAN_PREFIX) {
            return ino;
        }
        self.inos
            .by_path
            .get(norm)
            .or_else(|| self.inos.dir_birth.get(norm))
            .copied()
            .unwrap_or_else(|| path_ino(norm))
    }

    /// `st_nlink` of the regular file `norm` (1 unless hard-linked).
    pub fn nlink(&self, norm: &str) -> u64 {
        if norm.starts_with(ORPHAN_PREFIX) {
            return 0;
        }
        self.inos
            .by_path
            .names()
            .get(&self.ino(norm))
            .map_or(1, |n| n.len().max(1) as u64)
    }

    /// The name `path` stops naming its inode (unlink, rename-over). If its
    /// number was ever pinned or moved, later files there get a fresh one.
    /// Returns a surviving hard link that inherits `path`'s byte charge.
    fn forget_ino(&mut self, path: &str) -> Option<String> {
        let has_birth = self.inos.dir_birth.contains_key(path);
        if has_birth {
            Arc::make_mut(&mut self.inos).dir_birth.remove(path);
        }
        if self.inos.pins.store().ids.contains_key(path) {
            let t = Arc::make_mut(&mut self.inos);
            t.pins.forget(&path.to_string());
            // A pinned base directory used the default path hash. Reserve a
            // replacement number only now, when that hash actually retires.
            if !has_birth && !t.by_path.contains_key(path) {
                t.by_path.insert(path.to_string(), fresh_ino());
                return None;
            }
        }
        if !self.inos.by_path.contains_key(path) {
            return None;
        }
        let ino = self.ino(path);
        let t = Arc::make_mut(&mut self.inos);
        t.by_path.forget(&path.to_string(), ino, fresh_ino())
    }

    /// Remove name `path` from the charges, handing its byte charge to a
    /// surviving hard link (the payload lives on there).
    fn drop_name(&mut self, path: &str) {
        let ino = self.ino(path);
        let entry = self.lookup_entry(path).cloned();
        let charge = self.charges.remove(path);
        let heir = self.forget_ino(path);
        // An fd naming the inode by `path` follows it to a surviving link,
        // or (last name gone, still open) to an orphan that keeps the
        // payload and its charge until the last close.
        self.sweep();
        let held = self.open.opens.get(&ino).is_some_and(|o| o.name == path);
        let t = Arc::make_mut(&mut self.open);
        if let Some(o) = t.opens.get_mut(&ino).filter(|_| held) {
            match (&heir, entry) {
                (Some(h), _) => o.name = h.clone(),
                (None, Some(e @ (OverlayEntry::File(..) | OverlayEntry::Lazy(..)))) => {
                    let key = format!("{ORPHAN_PREFIX}{ino}");
                    o.last = String::from(path);
                    // The number stays the orphan's: a new file at `path`
                    // must not inherit it (its default hash).
                    Arc::make_mut(&mut self.inos)
                        .by_path
                        .insert(String::from(path), fresh_ino());
                    o.name = key.clone();
                    self.charges.insert(key.clone(), charge.unwrap_or(0));
                    t.orphans.insert(key, e);
                    return;
                }
                _ => (),
            }
        }
        // Charge move proved in Verus (`link_charge::drop_step`).
        if let Some(c) = charge {
            let h = heir
                .as_ref()
                .map(|h| self.charges.get(h).copied().unwrap_or(0));
            let (d, nh) = crate::link_charge::drop_step(self.delta_bytes, c, h);
            self.delta_bytes = d;
            if let (Some(heir), Some(v)) = (heir, nh) {
                self.charges.insert(heir, v);
            }
        }
    }

    /// Forget open inodes no fd holds any more; release their orphans.
    fn sweep(&mut self) {
        let dead: Vec<u64> = self
            .open
            .opens
            .iter()
            .filter(|(_, o)| o.refs.iter().all(|w| w.strong_count() == 0))
            .map(|(i, _)| *i)
            .collect();
        if dead.is_empty() {
            return;
        }
        let t = Arc::make_mut(&mut self.open);
        for ino in dead {
            let Some(o) = t.opens.remove(&ino) else {
                continue;
            };
            if t.orphans.remove(&o.name).is_some() {
                if let Some(c) = self.charges.remove(&o.name) {
                    self.delta_bytes = crate::link_charge::drop_step(self.delta_bytes, c, None).0;
                }
            }
        }
    }

    /// Open the regular file at backing path `norm` by identity: its fd
    /// handle key and the token that keeps the inode alive.
    pub fn open_handle(&mut self, norm: &str) -> Option<(String, Arc<OpenToken>)> {
        self.sweep();
        if norm.starts_with(ORPHAN_PREFIX)
            || !matches!(
                self.lookup_entry(norm),
                Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..))
            )
        {
            return None;
        }
        let ino = self.ino(norm);
        let tok = Arc::new(OpenToken);
        let o = Arc::make_mut(&mut self.open)
            .opens
            .entry(ino)
            .or_insert_with(|| OpenIno {
                name: String::from(norm),
                last: String::from(norm),
                born: String::from(norm),
                refs: Vec::new(),
                linkable: false,
            });
        o.refs.retain(|w| w.strong_count() > 0);
        o.refs.push(Arc::downgrade(&tok));
        Some((format!("{HANDLE_PREFIX}{ino}"), tok))
    }

    /// A token for a cloned fd on handle `key` (snapshot thaw), keeping its
    /// inode (and orphan) alive in this namespace.
    pub fn rehold(&mut self, key: &str) -> Option<Arc<OpenToken>> {
        let ino = key_ino(key, HANDLE_PREFIX)?;
        let o = Arc::make_mut(&mut self.open).opens.get_mut(&ino)?;
        let tok = Arc::new(OpenToken);
        o.refs.push(Arc::downgrade(&tok));
        Some(tok)
    }

    /// An open, unlinked regular file carried in by a snapshot image:
    /// `data` charged to this sandbox until the returned token's last fd
    /// closes (ENOSPC over quota).
    pub fn adopt_orphan(
        &mut self,
        last: &str,
        data: FileRef,
        mode: u16,
    ) -> Result<(String, Arc<OpenToken>), VfsError> {
        self.new_orphan(Some(last), data, mode, false)
    }

    /// `O_TMPFILE` in directory `dir`: an empty open orphan (nlink 0) that
    /// `linkat` can name unless opened with `O_EXCL` (`!linkable`).
    pub fn tmpfile(
        &mut self,
        dir: &str,
        mode: u16,
        linkable: bool,
    ) -> Result<(String, Arc<OpenToken>), VfsError> {
        match self.lookup_entry(dir) {
            Some(OverlayEntry::Dir(_)) => (),
            None | Some(OverlayEntry::Whiteout) => return Err(VfsError::NotFound),
            _ => return Err(VfsError::NotDir),
        }
        self.new_orphan(None, Arc::new(FileData::new()), mode, linkable)
            .map(|(k, t)| {
                // Linux names it `<dir>/#<ino>` in /proc/self/fd.
                let ino = key_ino(&k, HANDLE_PREFIX).expect("handle key");
                let o = Arc::make_mut(&mut self.open)
                    .opens
                    .get_mut(&ino)
                    .expect("new");
                o.last = if dir == "/" {
                    format!("/#{ino}")
                } else {
                    format!("{dir}/#{ino}")
                };
                (k, t)
            })
    }

    /// `linkat(fd, "", AT_EMPTY_PATH)` / `linkat("/proc/self/fd/N",
    /// AT_SYMLINK_FOLLOW)`: name the file of handle `key` at `new`. A linked
    /// file gets another hard link; an unlinked one only if it is a never
    /// linked `O_TMPFILE` (else ENOENT, like Linux).
    pub fn link_handle(&mut self, key: &str, new: &str) -> Result<(), VfsError> {
        let ino = key_ino(key, HANDLE_PREFIX).ok_or(VfsError::NotFound)?;
        let o = self.open.opens.get(&ino).ok_or(VfsError::NotFound)?;
        let name = o.name.clone();
        if !name.starts_with(ORPHAN_PREFIX) {
            return self.link("/", &name, new);
        }
        if !o.linkable {
            return Err(VfsError::NotFound);
        }
        let new = Self::normalize_path("/", new)?;
        if new.starts_with("/\0") || self.lookup_entry(&new).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        if let Some(slash) = new.rfind('/') {
            match self.lookup_entry(if slash == 0 { "/" } else { &new[..slash] }) {
                Some(OverlayEntry::Dir(_)) => (),
                None => return Err(VfsError::NotFound),
                _ => return Err(VfsError::NotDir),
            }
        }
        // Naming a tmpfile moves its charged slot, unlike adding a hard link.
        // Refuse an unaccounted orphan before changing either namespace table.
        let c = self
            .charges
            .get(&name)
            .copied()
            .ok_or(VfsError::QuotaExceeded)?;
        let t = Arc::make_mut(&mut self.open);
        let entry = t.orphans.remove(&name).ok_or(VfsError::NotFound)?;
        let o = t.opens.get_mut(&ino).expect("checked");
        o.name = new.clone();
        o.last = new.clone();
        o.linkable = false;
        self.charges.remove(&name);
        self.charges.insert(new.clone(), c);
        self.overlay.insert(new.clone(), entry);
        Arc::make_mut(&mut self.inos).by_path.insert(new, ino);
        Ok(())
    }

    fn new_orphan(
        &mut self,
        last: Option<&str>,
        data: FileRef,
        mode: u16,
        linkable: bool,
    ) -> Result<(String, Arc<OpenToken>), VfsError> {
        self.sweep();
        let delta = crate::link_charge::replace_delta(
            self.delta_bytes,
            0,
            data.len(),
            self.max_delta_bytes,
        )
        .ok_or(VfsError::QuotaExceeded)?;
        let ino = fresh_ino();
        let key = format!("{ORPHAN_PREFIX}{ino}");
        self.admit_name(&key)?;
        let tok = Arc::new(OpenToken);
        self.charges.insert(key.clone(), data.len());
        self.delta_bytes = delta;
        let t = Arc::make_mut(&mut self.open);
        t.orphans
            .insert(key.clone(), OverlayEntry::File(data, mode & 0o7777));
        t.opens.insert(
            ino,
            OpenIno {
                name: key,
                last: String::from(last.unwrap_or("")),
                born: String::new(),
                refs: alloc::vec![Arc::downgrade(&tok)],
                linkable,
            },
        );
        Ok((format!("{HANDLE_PREFIX}{ino}"), tok))
    }

    /// Payload and mode of handle `key` if its file is an open orphan.
    pub fn orphan_payload(&self, key: &str) -> Option<(FileRef, u16)> {
        self.open.orphan_payload(key)
    }

    /// Current name (or orphan key) of handle `key`.
    pub fn resolve_handle(&self, key: &str) -> Result<String, VfsError> {
        let ino = key_ino(key, HANDLE_PREFIX).ok_or(VfsError::NotFound)?;
        self.open
            .opens
            .get(&ino)
            .map(|o| o.name.clone())
            .ok_or(VfsError::NotFound)
    }

    /// Display name of handle `key` and whether its file was deleted.
    pub fn handle_name(&self, key: &str) -> Option<(String, bool)> {
        self.open.handle_name(key)
    }

    /// After `path`'s entry changed, give every other hard link of its
    /// inode the same payload and mode (one inode, many names). The bytes
    /// stay charged once, to `path`: with `new_payload` the others' charges
    /// (for the old bytes) are released, otherwise they move to `path`.
    fn sync_links(&mut self, path: &str, new_payload: bool) {
        let Some(names) = self.inos.by_path.names().get(&self.ino(path)) else {
            return;
        };
        let Some(entry) = self.overlay.get(path).cloned() else {
            return;
        };
        let others: Vec<String> = names.iter().filter(|n| *n != path).cloned().collect();
        for n in others {
            if let Some(c) = self.charges.take(&n) {
                // Charge move proved in Verus (`link_charge::sync_step`).
                let p = self.charges.get(path).copied().unwrap_or(0);
                let (d, np) = crate::link_charge::sync_step(self.delta_bytes, p, c, new_payload);
                self.delta_bytes = d;
                if !new_payload {
                    self.charges.insert(path.to_string(), np);
                }
            }
            self.overlay.insert(n, entry.clone());
        }
    }

    /// `link(old, new)` for a regular file: `new` names the same inode.
    pub fn link(&mut self, cwd: &str, old: &str, new: &str) -> Result<(), VfsError> {
        let old = Self::normalize_path(cwd, old)?;
        let new = Self::normalize_path(cwd, new)?;
        // Linux errno order (`vfs_errno::link_decide`, Verus-proved).
        link_decide(
            self.anc(&old),
            self.kind(&old),
            self.anc(&new),
            self.kind(&new),
        )
        .map_err(fail_err)?;
        let Some(entry) = self.lookup_entry(&old).cloned() else {
            return Err(VfsError::NotFound);
        };
        self.admit_name(&new)?;
        self.charges.insert(new.clone(), 0);
        self.overlay.insert(new.clone(), entry);
        let ino = self.ino(&old);
        let t = Arc::make_mut(&mut self.inos);
        t.by_path.link(&old, &new, ino);
        Ok(())
    }

    /// Snapshot the current state and make it the new baseline for `/proc/self/vfs_diff`.
    pub fn reset_diff_baseline(&mut self) -> VfsSnapshot {
        let snap = self.snapshot();
        self.diff_baseline = Some(snap.without_open());
        self.diff_folded.clear();
        snap
    }

    /// Format O(changed) dirty entries since the current diff baseline for `/proc/self/vfs_diff`.
    ///
    /// Line format: `<M|D|R> <size_bytes> <path>\n`
    pub fn format_proc_vfs_diff(&self) -> String {
        let empty = VfsSnapshot {
            portable_base: None,
            custom_namespace: false,
            layer: None,
            links: false,
            inos: Inos::default(),
            open: Arc::default(),
            charges: Charges::default(),
            delta_bytes: 0,
        };
        let baseline = self.diff_baseline.as_ref().unwrap_or(&empty);
        let mut out = String::new();
        for entry in self.diff_since_with(baseline, &self.diff_folded) {
            match entry.kind {
                VfsChangeKind::FileModified { size, .. } => {
                    out.push_str(&format!("M {} {}\n", size, entry.path));
                }
                VfsChangeKind::DirCreated { .. } => {
                    out.push_str(&format!("D 0 {}\n", entry.path));
                }
                VfsChangeKind::SymlinkCreated { ref target } => {
                    out.push_str(&format!("L {} {}\n", target.len(), entry.path));
                }
                VfsChangeKind::Removed => {
                    out.push_str(&format!("R 0 {}\n", entry.path));
                }
                // Content changed at this path too (dirty detection).
                VfsChangeKind::Linked { size, .. } => {
                    out.push_str(&format!("M {} {}\n", size, entry.path));
                }
            }
        }
        out
    }

    /// Create a directory at `path` (0755, `mkdir -m` under umask 022).
    pub fn mkdir(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        self.mkdir_mode(cwd, raw, 0o755)
    }

    /// Every proper ancestor of normalized `path` is a directory.
    fn check_ancestors(&self, path: &str) -> Result<(), VfsError> {
        for (slash, _) in path.match_indices('/').skip(1) {
            match self.lookup_entry(&path[..slash]) {
                Some(OverlayEntry::Dir(_)) => (),
                Some(OverlayEntry::Whiteout) | None => return Err(VfsError::NotFound),
                Some(_) => return Err(VfsError::NotDir),
            }
        }
        Ok(())
    }

    /// Ancestor walk of `path` for the errno decisions.
    fn anc(&self, path: &str) -> Anc {
        match self.check_ancestors(path) {
            Ok(()) => Anc::Ok,
            Err(VfsError::NotDir) => Anc::NotDir,
            Err(_) => Anc::Missing,
        }
    }

    /// What `path` resolves to, for the errno decisions.
    fn kind(&self, path: &str) -> Kind {
        match self.lookup_entry(path) {
            None | Some(OverlayEntry::Whiteout) => Kind::Absent,
            Some(OverlayEntry::Dir(_)) => Kind::Dir,
            Some(_) => Kind::NonDir,
        }
    }

    /// Errno for a name that does not exist: ENOTDIR if an ancestor is
    /// not a directory (Linux path walk), else ENOENT.
    fn missing(&self, path: &str) -> VfsError {
        self.check_ancestors(path)
            .err()
            .unwrap_or(VfsError::NotFound)
    }

    /// `mkdir(2)` with explicit permission bits (already umask-masked).
    pub fn mkdir_mode(&mut self, cwd: &str, raw: &str, mode: u16) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        if self.lookup_entry(&path).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        // Linux mkdir(2): every ancestor must already be a directory
        // (ENOENT / ENOTDIR). `create_dir_all` relies on this to know when
        // to create parents; succeeding here left orphaned subtrees.
        for (slash, _) in path.match_indices('/').skip(1) {
            match self.lookup_entry(&path[..slash]) {
                Some(OverlayEntry::Dir(_)) => (),
                Some(
                    OverlayEntry::File(..)
                    | OverlayEntry::Lazy(..)
                    | OverlayEntry::Socket(..)
                    | OverlayEntry::Symlink(_),
                ) => {
                    return Err(VfsError::NotDir);
                }
                Some(OverlayEntry::Whiteout) | None => return Err(VfsError::NotFound),
            }
        }
        self.admit_name(&path)?;
        Arc::make_mut(&mut self.inos)
            .dir_birth
            .insert(path.clone(), fresh_ino());
        self.charges.insert(path.clone(), 0);
        self.overlay.insert(path, OverlayEntry::Dir(mode & 0o7777));
        Ok(())
    }

    /// ENOSPC if creating `path` would exceed the inode ceiling.
    /// Store `entry` at `path` (the overlay, or an open orphan's slot).
    fn put(&mut self, path: String, entry: OverlayEntry) {
        if path.starts_with(ORPHAN_PREFIX) {
            Arc::make_mut(&mut self.open).orphans.insert(path, entry);
        } else {
            self.overlay.insert(path, entry);
        }
    }

    fn admit_name(&mut self, path: &str) -> Result<(), VfsError> {
        self.after_orphan_refund(|s| s.check_name_capacity(path))
    }

    fn check_name_capacity(&self, path: &str) -> Result<(), VfsError> {
        if self.charges.contains_key(path) || self.charges.len() < self.max_inodes {
            Ok(())
        } else {
            Err(VfsError::QuotaExceeded)
        }
    }

    /// Names (inodes) this sandbox currently charges.
    pub fn inodes(&self) -> usize {
        self.charges.len()
    }

    /// Set the inode ceiling (existing names are kept; new ones get ENOSPC).
    pub fn set_max_inodes(&mut self, max: usize) {
        self.max_inodes = max;
    }

    /// AF_UNIX `bind`: create a socket inode at `path` (EEXIST if the name
    /// exists, ENOENT/ENOTDIR for a bad parent), like Linux `mknod(S_IFSOCK)`.
    pub fn mksock(&mut self, cwd: &str, raw: &str, id: u64) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        if path == "/" || self.lookup_entry(&path).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        for (slash, _) in path.match_indices('/').skip(1) {
            match self.lookup_entry(&path[..slash]) {
                Some(OverlayEntry::Dir(_)) => (),
                Some(_) => return Err(VfsError::NotDir),
                None => return Err(VfsError::NotFound),
            }
        }
        self.admit_name(&path)?;
        self.charges.insert(path.clone(), 0);
        self.overlay.insert(path, OverlayEntry::Socket(id, 0o755));
        Ok(())
    }

    /// The socket id named by `path`: `Ok(None)` for a non-socket name.
    pub fn socket_id(&self, cwd: &str, raw: &str) -> Result<Option<u64>, VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        match self.lookup_entry(&path) {
            Some(OverlayEntry::Socket(id, _)) => Ok(Some(*id)),
            Some(_) => Ok(None),
            None => Err(VfsError::NotFound),
        }
    }

    /// Create a symlink inode at `path` naming `target` (EEXIST if the
    /// name exists, ENOENT/ENOTDIR for a bad parent). The target bytes are
    /// charged to the delta quota like file contents (ENOSPC).
    pub fn symlink(&mut self, cwd: &str, raw: &str, target: &[u8]) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        if path == "/" || self.lookup_entry(&path).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        for (slash, _) in path.match_indices('/').skip(1) {
            match self.lookup_entry(&path[..slash]) {
                Some(OverlayEntry::Dir(_)) => (),
                Some(_) => return Err(VfsError::NotDir),
                None => return Err(VfsError::NotFound),
            }
        }
        let delta = self.admitted_write_delta(&path, target.len())?;
        let payload = LinkTarget::new(&self.retention, target)?;
        self.delta_bytes = delta;
        self.charges.insert(path.clone(), target.len());
        self.overlay.insert(path, OverlayEntry::Symlink(payload));
        self.links = true;
        Ok(())
    }

    /// The target of the symlink at canonical `path`: EINVAL for another
    /// inode, ENOENT for none.
    pub fn readlink(&self, path: &str) -> Result<LinkTarget, VfsError> {
        match self.lookup_entry(path) {
            Some(OverlayEntry::Symlink(t)) => Ok(t.clone()),
            Some(_) => Err(VfsError::InvalidPath),
            None => Err(VfsError::NotFound),
        }
    }

    /// Whole-file and partial writes must replace the charge of the same
    /// inode. Only follow an explicitly recorded hard-link relationship.
    fn payload_charge_path(&self, path: String) -> String {
        if self.charges.get(&path).copied().unwrap_or(0) != 0 {
            return path;
        }
        self.inos
            .by_path
            .get(&path)
            .and_then(|ino| self.inos.by_path.names().get(ino))
            .filter(|names| names.contains(&path))
            .and_then(|names| {
                names
                    .iter()
                    .find(|n| self.charges.get(n).copied().unwrap_or(0) != 0)
            })
            .cloned()
            .unwrap_or(path)
    }

    /// Settle deferred last-close refunds only on a would-be quota denial.
    fn admitted_write_delta(&mut self, path: &str, len: usize) -> Result<usize, VfsError> {
        self.after_orphan_refund(|s| {
            s.check_name_capacity(path)?;
            let old = s.charges.get(path).copied().unwrap_or(0);
            crate::link_charge::replace_delta(s.delta_bytes, old, len, s.max_delta_bytes)
                .ok_or(VfsError::QuotaExceeded)
        })
    }

    fn after_orphan_refund<T>(
        &mut self,
        check: impl Fn(&Self) -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let result = check(self);
        if matches!(result, Err(VfsError::QuotaExceeded)) && !self.open.orphans.is_empty() {
            self.sweep();
            return check(self);
        }
        result
    }

    pub fn check_write_quota(&mut self, cwd: &str, raw: &str, len: usize) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        let path = self.payload_charge_path(path);
        self.admitted_write_delta(&path, len).map(|_| ())
    }

    /// Write (create or replace) a file at `path`, enforcing `max_delta_bytes`.
    pub fn write_file(&mut self, cwd: &str, raw: &str, data: &[u8]) -> Result<(), VfsError> {
        // Out of frames is ENOSPC, as for Linux tmpfs.
        let data = FileData::from_bytes(data).ok_or(VfsError::QuotaExceeded)?;
        self.write_file_arc(cwd, raw, Arc::new(data))
    }

    /// `write_file` taking ownership of an already shared payload (no copy).
    /// Keeps an existing file's permission bits; a new file gets 0644
    /// (0666 under the fixed umask 022).
    pub fn write_file_arc(&mut self, cwd: &str, raw: &str, data: FileRef) -> Result<(), VfsError> {
        self.write_file_inner(cwd, raw, data, None)
    }

    /// Create or replace a file with explicit permission bits (tar headers,
    /// `open(O_CREAT, mode)` after umask).
    pub fn write_file_mode(
        &mut self,
        cwd: &str,
        raw: &str,
        data: &[u8],
        mode: u16,
    ) -> Result<(), VfsError> {
        let data = FileData::from_bytes(data).ok_or(VfsError::QuotaExceeded)?;
        self.write_file_inner(cwd, raw, Arc::new(data), Some(mode & 0o7777))
    }

    /// Name a lazy lower-layer file. Its bytes live in the shared
    /// `lazyfs` content cache, not this tenant's delta, so the charge is 0
    /// (only the inode counts); writes copy up through `write_file`.
    pub fn insert_lazy(
        &mut self,
        raw: &str,
        file: Arc<crate::lazyfs::LazyFile>,
        mode: u16,
    ) -> Result<(), VfsError> {
        let path = Self::normalize_path("/", raw)?;
        if matches!(self.lookup_entry(&path), Some(OverlayEntry::Dir(_))) {
            return Err(VfsError::IsDir);
        }
        self.admit_name(&path)?;
        if let Some(old) = self.charges.insert(path.clone(), 0) {
            self.delta_bytes -= old;
        }
        self.put(path, OverlayEntry::Lazy(file, mode & 0o7777));
        Ok(())
    }

    /// Permission bits (`0o7777`) of a regular file.
    pub fn file_mode(&self, cwd: &str, raw: &str) -> Result<u16, VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(_, mode) | OverlayEntry::Lazy(_, mode)) => Ok(*mode),
            Some(OverlayEntry::Dir(_)) => Err(VfsError::IsDir),
            Some(OverlayEntry::Socket(..)) => Err(VfsError::IsSocket),
            Some(OverlayEntry::Symlink(_)) => Ok(0o777),
            Some(OverlayEntry::Whiteout) | None => Err(VfsError::NotFound),
        }
    }

    /// Full Linux `st_mode` (type and permission bits) of a VFS inode.
    pub fn st_mode(&self, cwd: &str, raw: &str) -> Result<u32, VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(_, m) | OverlayEntry::Lazy(_, m)) => {
                Ok(0o100000 | u32::from(*m))
            }
            Some(OverlayEntry::Dir(m)) => Ok(0o040000 | u32::from(*m)),
            Some(OverlayEntry::Socket(_, m)) => Ok(0o140000 | u32::from(*m)),
            Some(OverlayEntry::Symlink(_)) => Ok(0o120777),
            Some(OverlayEntry::Whiteout) | None => Err(VfsError::NotFound),
        }
    }

    /// `chmod`: an O(1) metadata copy-up (file payloads stay shared).
    /// Only the new name is an inode charge; bytes stay charged where they were.
    pub fn chmod(&mut self, cwd: &str, raw: &str, mode: u16) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        let mode = mode & 0o7777;
        let entry = match self.lookup_entry(&path) {
            Some(OverlayEntry::File(data, _)) => OverlayEntry::File(Arc::clone(data), mode),
            Some(OverlayEntry::Lazy(f, _)) => OverlayEntry::Lazy(Arc::clone(f), mode),
            Some(OverlayEntry::Dir(_)) => OverlayEntry::Dir(mode),
            Some(OverlayEntry::Socket(id, _)) => OverlayEntry::Socket(*id, mode),
            // Link modes are fixed at 0777 (Linux: lchmod is EOPNOTSUPP).
            Some(OverlayEntry::Symlink(_)) => return Err(VfsError::InvalidPath),
            Some(OverlayEntry::Whiteout) | None => return Err(VfsError::NotFound),
        };
        if !self.charges.contains_key(&path) {
            self.admit_name(&path)?;
            self.charges.insert(path.clone(), 0);
        }
        self.put(path.clone(), entry);
        self.sync_links(&path, false);
        Ok(())
    }

    /// Linux `file_remove_privs` after a content change by a caller without
    /// CAP_FSETID: clear S_ISUID always, and S_ISGID when group-execute is
    /// set (S_ISGID without S_IXGRP is mandatory locking, left alone).
    /// The entry was just written, so this is an in-place O(1) mode edit.
    fn kill_suid(&mut self, path: &str, unprivileged: bool) {
        if !unprivileged {
            return;
        }
        let slot = if path.starts_with(ORPHAN_PREFIX) {
            Arc::make_mut(&mut self.open).orphans.get_mut(path)
        } else {
            self.overlay.get_mut(path)
        };
        if let Some(OverlayEntry::File(_, mode)) = slot {
            let mut kill = 0o4000;
            if *mode & 0o010 != 0 {
                kill |= 0o2000;
            }
            *mode &= !kill;
            self.sync_links(path, false);
        }
    }

    fn write_file_inner(
        &mut self,
        cwd: &str,
        raw: &str,
        data: FileRef,
        mode: Option<u16>,
    ) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        // Writing to `/proc/self/vfs_diff` resets the O(changed) dirty-tracking baseline in O(1).
        if path == "/proc/self/vfs_diff" {
            self.reset_diff_baseline();
            return Ok(());
        }
        let old_mode = match self.lookup_entry(&path) {
            Some(OverlayEntry::Dir(_)) => return Err(VfsError::IsDir),
            Some(OverlayEntry::File(_, m) | OverlayEntry::Lazy(_, m)) => Some(*m),
            _ => None,
        };
        // Creating a name: like Linux open(O_CREAT), every ancestor must be
        // a directory (ENOENT / ENOTDIR). Without this a create under a
        // missing or non-directory parent left an unreachable orphan name.
        if old_mode.is_none() {
            self.check_ancestors(&path)?;
        }
        let mode = mode
            .or(old_mode)
            .unwrap_or_else(|| default_seed_mode(&data));
        let path = self.payload_charge_path(path);
        let new_delta = self.admitted_write_delta(&path, data.len())?;
        self.charges.insert(path.clone(), data.len());
        self.delta_bytes = new_delta;
        self.put(path.clone(), OverlayEntry::File(data, mode));
        self.sync_links(&path, true);
        Ok(())
    }

    /// Read a file (including built-in `/dev/null`, `/dev/zero`, `/proc/*` pseudo-files).
    pub fn read_file(&self, cwd: &str, raw: &str) -> Result<FileRef, VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        let pseudo = |b: &[u8]| {
            FileData::from_bytes(b)
                .map(Arc::new)
                .ok_or(VfsError::QuotaExceeded)
        };
        match path.as_str() {
            "/dev/null" => return pseudo(&[][..]),
            "/proc/rk/snapshot" => return pseudo(&[][..]),
            "/dev/zero" => return pseudo(&[0u8; 64][..]),
            "/proc/cpuinfo" => {
                return pseudo(crate::linux_abi::render_cpuinfo(hal::percpu::online()).as_bytes());
            }
            "/sys/devices/system/cpu/online" | "/sys/devices/system/cpu/possible" => {
                return pseudo(crate::linux_abi::render_cpu_list(hal::percpu::online()).as_bytes());
            }
            "/proc/meminfo" => return pseudo(crate::linux_abi::render_meminfo().as_bytes()),
            // The tenant cgroup's controllers and (unthrottled) bandwidth:
            // std's available_parallelism reads cpu.max on every call.
            "/sys/fs/cgroup/cgroup.controllers" | "/sys/fs/cgroup/cgroup.subtree_control" => {
                return pseudo(b"cpu memory pids\n".as_slice());
            }
            "/sys/fs/cgroup/cpu.max" => return pseudo(b"max 100000\n".as_slice()),
            // Linux default heuristic overcommit. jemalloc (rustc) reads this at init;
            // a missing file makes it assume no overcommit and purge differently.
            "/proc/sys/vm/overcommit_memory" => return pseudo(b"0\n".as_slice()),
            "/proc/sys/kernel/overflowuid" | "/proc/sys/kernel/overflowgid" => {
                return pseudo(b"65534\n".as_slice());
            }
            // jemalloc reads this at init too. rk never backs memory with
            // huge pages, so it reports Linux's `never` mode truthfully.
            "/sys/kernel/mm/transparent_hugepage/enabled" => {
                return pseudo(b"always madvise [never]\n".as_slice());
            }
            // cgroup v2 only, viewed from the tenant's cgroup namespace root
            // (Rust std's available_parallelism reads this).
            "/proc/self/cgroup" => return pseudo(b"0::/\n".as_slice()),
            "/proc/self/stat" => {
                return pseudo(
                    b"1 (rust-kernel) R 0 1 1 0 -1 4194304 0 0 0 0 10 2 0 0 20 0 1 0 0 0 0\n"
                        .as_slice(),
                );
            }
            "/proc/self/vfs_diff" => {
                let text = self.format_proc_vfs_diff();
                return pseudo(text.as_bytes());
            }
            "/sys/fs/cgroup/cpu.stat" => {
                return pseudo(crate::linux_abi::render_cpu_stat().as_bytes());
            }
            crate::linux_abi::CPU_WEIGHT_PATH => {
                return pseudo(alloc::format!("{}\n", crate::stats::cpu_weight()).as_bytes());
            }
            "/sys/fs/cgroup/memory.current" => {
                let (cur, _) = crate::linux_abi::memcg_stats();
                return pseudo(alloc::format!("{}\n", cur * hal::PAGE_SIZE).as_bytes());
            }
            "/sys/fs/cgroup/pids.current" => {
                return pseudo(crate::linux_abi::render_pids().0.as_bytes());
            }
            crate::linux_abi::PIDS_MAX_PATH => {
                return pseudo(crate::linux_abi::render_pids().1.as_bytes());
            }
            "/proc/sys/fs/file-nr" => {
                return pseudo(crate::linux_abi::render_file_nr().0.as_bytes());
            }
            crate::linux_abi::FILE_MAX_PATH => {
                return pseudo(crate::linux_abi::render_file_nr().1.as_bytes());
            }
            crate::linux_abi::DROP_CACHES_PATH => return pseudo(b"".as_slice()),
            crate::linux_abi::MEMORY_MAX_PATH => {
                let max = crate::linux_abi::memcg_tenant_max();
                return pseudo(crate::linux_abi::render_memory_max(max).as_bytes());
            }
            "/sys/fs/cgroup/memory.events" => {
                let kills = crate::linux_abi::memcg_oom_kills();
                let text = alloc::format!(
                    "low 0\nhigh 0\nmax {kills}\noom {kills}\noom_kill {kills}\noom_group_kill 0\n"
                );
                return pseudo(text.as_bytes());
            }
            _ => {}
        }
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(buf, _)) => Ok(Arc::clone(buf)),
            Some(OverlayEntry::Lazy(f, _)) => crate::lazyfs::load(f).map_err(|()| VfsError::Io),
            Some(OverlayEntry::Dir(_)) => Err(VfsError::IsDir),
            Some(OverlayEntry::Socket(..)) => Err(VfsError::IsSocket),
            // Reached only when a caller left the final link unfollowed.
            Some(OverlayEntry::Symlink(_)) => Err(VfsError::Loop),
            Some(OverlayEntry::Whiteout) | None => Err(VfsError::NotFound),
        }
    }

    /// Remove only a visible empty directory, preserving the immutable base.
    pub fn rmdir(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        let k = self.kind(&path);
        let nonempty = k == Kind::Dir && !self.descendants(&path).is_empty();
        // Linux errno order (`vfs_errno::rmdir_decide`, Verus-proved).
        rmdir_decide(self.anc(&path), path == "/", k, nonempty).map_err(fail_err)?;
        self.charges.remove(&path);
        let _ = self.forget_ino(&path);
        self.hide(path);
        Ok(())
    }

    /// Make `path` invisible. A whiteout is only needed when a lower layer
    /// has the name; otherwise the overlay entry is dropped, so create/remove
    /// and rename churn cannot grow the overlay without bound.
    fn hide(&mut self, path: String) {
        if path.starts_with(ORPHAN_PREFIX) {
            Arc::make_mut(&mut self.open).orphans.remove(&path);
            return;
        }
        if Self::lookup_in_layer(self.base.as_deref(), &path).is_some() {
            self.overlay.insert(path, OverlayEntry::Whiteout);
        } else {
            self.overlay.remove(&path);
        }
    }

    /// Remove a file at `path` (records a whiteout in the CoW overlay).
    pub fn unlink(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        // Linux errno order (`vfs_errno::unlink_decide`, Verus-proved).
        unlink_decide(self.anc(&path), self.kind(&path)).map_err(fail_err)?;
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..) | OverlayEntry::Symlink(_)) => {
                self.drop_name(&path);
                self.hide(path);
                Ok(())
            }
            Some(OverlayEntry::Socket(..)) => {
                self.charges.remove(&path);
                let _ = self.forget_ino(&path);
                self.hide(path);
                Ok(())
            }
            Some(OverlayEntry::Dir(_)) => Err(VfsError::IsDir),
            Some(OverlayEntry::Whiteout) | None => Err(self.missing(&path)),
        }
    }

    /// Collect subtree entries newest-first, retaining whiteouts until older layers are merged.
    fn descendants(&self, path: &str) -> BTreeMap<String, OverlayEntry> {
        // Candidates: every key under `path/` in the overlay or any layer
        // (ordered-map range, trusted). Each is resolved through
        // `lookup_entry` (the proved `visible` + merged index), so the
        // result is exactly the visible subtree the overlay model moves.
        let prefix = format!("{path}/");
        let mut found = BTreeMap::new();
        let layers = core::iter::successors(self.base.as_deref(), |layer| layer.parent.as_deref());
        for map in core::iter::once(&self.overlay).chain(layers.map(|l| &l.entries)) {
            for (key, _) in map
                .range(prefix.clone()..)
                .take_while(|(key, _)| key.starts_with(&prefix))
            {
                if !found.contains_key(key) {
                    if let Some(e) = self.lookup_entry(key) {
                        found.insert(key.clone(), e.clone());
                    }
                }
            }
        }
        found
    }

    /// Move a name and its visible subtree. All rejection paths precede the commit.
    pub fn rename(
        &mut self,
        cwd: &str,
        old: &str,
        new: &str,
        noreplace: bool,
    ) -> Result<(), VfsError> {
        if old.is_empty() || new.is_empty() {
            return Err(VfsError::NotFound);
        }
        let old = Self::normalize_path(cwd, old)?;
        let new = Self::normalize_path(cwd, new)?;
        let below = |a: &str, b: &str| under(a.as_bytes(), b.as_bytes());
        let (src_k, dst_k) = (self.kind(&old), self.kind(&new));
        let facts = RenameFacts {
            old_anc: self.anc(&old),
            new_anc: self.anc(&new),
            root: old == "/" || new == "/",
            src: src_k,
            dst: dst_k,
            noreplace,
            same_path: old == new,
            // `/` is below nothing; under `/` is handled by `root`.
            new_under_old: below(&new, &old),
            old_under_new: below(&old, &new),
            same_ino: dst_k != Kind::Absent
                && self
                    .inos
                    .by_path
                    .names()
                    .get(&self.ino(&old))
                    .is_some_and(|n| n.contains(&new)),
            dst_nonempty: dst_k == Kind::Dir && !self.descendants(&new).is_empty(),
        };
        // Linux errno order (`vfs_errno::rename_decide`, Verus-proved).
        if rename_decide(facts).map_err(fail_err)? == RenameAct::Noop {
            return Ok(());
        }
        let Some(src) = self.lookup_entry(&old).cloned() else {
            return Err(VfsError::NotFound);
        };
        let is_dir = src_k == Kind::Dir;
        let mut moves = if is_dir {
            self.descendants(&old)
        } else {
            BTreeMap::new()
        };
        moves.insert(old.clone(), src);
        // Destinations from the Verus-proved `overlay_move::plan`: each is
        // its source rebased under `new`, none is a source and none
        // repeats, so this one-at-a-time loop equals the simultaneous
        // `Rename` step of the `overlay_step` model.
        let froms: Vec<Vec<u8>> = moves.keys().map(|k| k.as_bytes().to_vec()).collect();
        let tos = plan(&froms, old.as_bytes(), new.as_bytes())
            .ok_or(VfsError::InvalidPath)?
            .into_iter()
            .map(String::from_utf8) // UTF-8 suffix onto a UTF-8 prefix: never fails
            .collect::<Result<Vec<String>, _>>()
            .map_err(|_| VfsError::InvalidPath)?;
        // Every destination becomes this sandbox's inode; names copied up
        // from a lower layer are new ones (ENOSPC before anything moves).
        let copied_up = moves
            .keys()
            .filter(|k| !self.charges.contains_key(*k))
            .count();
        self.after_orphan_refund(|s| {
            // A directory destination must be empty, so only the top-level
            // destination can displace a visible name. Its slot is released
            // unless drop_name must preserve the last live fd as an orphan.
            let displaced = usize::from(s.charges.contains_key(&new));
            let ino = s.ino(&new);
            let orphan = matches!(
                s.lookup_entry(&new),
                Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..))
            ) && s
                .open
                .opens
                .get(&ino)
                .is_some_and(|o| o.name == new && o.refs.iter().any(|w| w.strong_count() != 0))
                && !s
                    .inos
                    .by_path
                    .names()
                    .get(&ino)
                    .is_some_and(|names| names.iter().any(|name| name != &new));
            let added = copied_up
                .checked_add(usize::from(orphan))
                .ok_or(VfsError::QuotaExceeded)?;
            crate::link_charge::replace_delta(s.charges.len(), displaced, added, s.max_inodes)
                .map(|_| ())
                .ok_or(VfsError::QuotaExceeded)
        })?;
        let mut renumber = Vec::with_capacity(moves.len());
        for ((from, entry), to) in moves.into_iter().zip(tos) {
            renumber.push((self.ino(&from), from.clone(), to.clone()));
            self.drop_name(&to);
            let charge = self.charges.remove(&from).unwrap_or(0);
            self.charges.insert(to.clone(), charge);
            self.hide(from);
            self.overlay.insert(to, entry);
        }
        // The inode keeps its number under the new name; each vacated name
        // gets a fresh one so its old hash (now carried by `to`) is not reused.
        let t = Arc::make_mut(&mut self.inos);
        for (ino, from, to) in renumber {
            t.dir_birth.remove(&from); // by_path carries the inode at `to` below
            if from != to {
                t.pins.rename(&from, &to);
            }
            t.by_path.move_name(&from, &to, ino, fresh_ino());
            if self.open.opens.get(&ino).is_some_and(|o| o.name == from) {
                if let Some(o) = Arc::make_mut(&mut self.open).opens.get_mut(&ino) {
                    o.name = to;
                }
            }
        }
        Ok(())
    }

    /// Check if `path` exists as a directory.
    pub fn is_dir(&self, cwd: &str, raw: &str) -> bool {
        Self::normalize_path(cwd, raw)
            .ok()
            .is_some_and(|p| matches!(self.lookup_entry(&p), Some(OverlayEntry::Dir(_))))
    }

    pub fn delta_bytes(&self) -> usize {
        self.delta_bytes
    }

    /// Release orphans whose last fd closed (deferred: fds drop without
    /// the namespace lock; the charge is settled at the next observation).
    pub fn reap(&mut self) {
        self.sweep();
    }

    pub fn usage(&self) -> VfsUsage {
        VfsUsage {
            bytes: self.delta_bytes,
            max_bytes: self.max_delta_bytes,
            inodes: self.inodes(),
            max_inodes: self.max_inodes,
        }
    }

    /// Truncate or zero-extend a file to `new_len` bytes.
    pub fn truncate_file(&mut self, cwd: &str, raw: &str, new_len: usize) -> Result<(), VfsError> {
        // O(pages) refcount copy; only the new tail page is materialised.
        let mut data = FileData::clone(&*self.read_file(cwd, raw)?);
        // Charge before growing: `set_len` materialises zero pages, so an
        // unchecked `ftruncate(fd, huge)` exhausted kernel memory before the
        // quota check in `write_file_inner` ran (P3.1 fuzz finding).
        if new_len > data.len() {
            self.check_write_quota(cwd, raw, new_len)?;
        }
        data.set_len(new_len).ok_or(VfsError::QuotaExceeded)?;
        self.write_file_arc(cwd, raw, Arc::new(data))
    }

    /// Compute the net workspace diff since `base_snap` in **O(changed)** time.
    ///
    /// Walks only the active `overlay` and any `VfsLayer`s stacked above `base_snap`,
    /// stopping immediately at the shared `Arc<VfsLayer>` pointer without scanning
    /// unchanged base files. Ideal for incremental S3/R2 snapshot sync and zero-scan
    /// `justrust` dirty detection.
    pub fn diff_since(&self, base_snap: &VfsSnapshot) -> Vec<VfsDiffEntry> {
        self.diff_since_with(base_snap, &BTreeMap::new())
    }

    /// [`Self::diff_since`] where `folded` overrides the baseline entry of
    /// its paths (see `diff_folded`).
    fn diff_since_with(
        &self,
        base_snap: &VfsSnapshot,
        folded: &BTreeMap<String, Option<OverlayEntry>>,
    ) -> Vec<VfsDiffEntry> {
        let gone = OverlayEntry::Whiteout;
        let mut touched: BTreeMap<&str, &OverlayEntry> = BTreeMap::new();

        // 1. Newest mutations live in the active mutable overlay.
        for (path, entry) in &self.overlay {
            touched.insert(path.as_str(), entry);
        }

        // 2. Walk intermediate immutable layers until we hit `base_snap.layer`.
        let mut cur = self.base.as_ref();
        while let Some(layer) = cur {
            if let Some(base_layer) = base_snap.layer.as_ref() {
                if Arc::ptr_eq(layer, base_layer) {
                    break;
                }
            }
            for (path, entry) in &layer.entries {
                touched.entry(path.as_str()).or_insert(entry);
            }
            cur = layer.parent.as_ref();
        }

        // A folded path changed since the baseline even if its entry left
        // the overlay (a whiteout over nothing is not kept).
        for path in folded.keys() {
            if !touched.contains_key(path.as_str()) {
                touched.insert(path.as_str(), self.lookup_entry(path).unwrap_or(&gone));
            }
        }
        let base_ref = base_snap.layer.as_deref();
        let mut diff = Vec::with_capacity(touched.len());
        for (path, entry) in touched {
            let prev = match folded.get(path) {
                Some(e) => e.as_ref(),
                None => Self::lookup_in_layer(base_ref, path),
            };
            match entry {
                OverlayEntry::File(buf, mode) => {
                    // A chmod alone is a change too (git tracks the x bit).
                    let unchanged = match prev {
                        Some(OverlayEntry::File(old, old_mode)) => {
                            old_mode == mode && (Arc::ptr_eq(old, buf) || old.same_content(buf))
                        }
                        Some(OverlayEntry::Lazy(old, old_mode)) => {
                            old_mode == mode
                                && old.size == buf.len() as u64
                                && crate::lazyfs::load(old).is_ok_and(|d| d.same_content(buf))
                        }
                        _ => false,
                    };
                    if !unchanged {
                        diff.push(VfsDiffEntry {
                            path: path.to_string(),
                            kind: VfsChangeKind::FileModified {
                                digest: buf.digest(),
                                size: buf.len(),
                                mode: *mode,
                            },
                        });
                    }
                }
                OverlayEntry::Dir(mode) => {
                    if !matches!(prev, Some(OverlayEntry::Dir(m)) if m == mode) {
                        diff.push(VfsDiffEntry {
                            path: path.to_string(),
                            kind: VfsChangeKind::DirCreated { mode: *mode },
                        });
                    }
                }
                // A lazy entry in the overlay is a mount or a chmod of a
                // lower file: its bytes are the indexed content.
                OverlayEntry::Lazy(f, mode) => {
                    let unchanged = matches!(
                        prev,
                        Some(OverlayEntry::Lazy(old, old_mode))
                            if old_mode == mode && old.sha256 == f.sha256
                    );
                    if !unchanged {
                        if let Ok(buf) = crate::lazyfs::load(f) {
                            diff.push(VfsDiffEntry {
                                path: path.to_string(),
                                kind: VfsChangeKind::FileModified {
                                    digest: buf.digest(),
                                    size: buf.len(),
                                    mode: *mode,
                                },
                            });
                        }
                    }
                }
                // Socket inodes name live kernel objects: not workspace content.
                OverlayEntry::Socket(..) => {}
                OverlayEntry::Symlink(t) => {
                    if !matches!(prev, Some(OverlayEntry::Symlink(o)) if o == t) {
                        diff.push(VfsDiffEntry {
                            path: path.to_string(),
                            kind: VfsChangeKind::SymlinkCreated { target: t.to_vec() },
                        });
                    }
                }
                OverlayEntry::Whiteout => {
                    if prev.is_some() {
                        diff.push(VfsDiffEntry {
                            path: path.to_string(),
                            kind: VfsChangeKind::Removed,
                        });
                    }
                }
            }
        }
        self.link_diff(&mut diff);
        diff
    }

    /// Hard links in a diff: every changed name of a multi-name inode but
    /// its canonical (smallest live) name becomes `Linked` to it, so applying
    /// the delta keeps one inode (sharing, `st_nlink`) instead of copies.
    fn link_diff(&self, diff: &mut [VfsDiffEntry]) {
        if self.inos.by_path.names().is_empty() {
            return;
        }
        let changed: alloc::collections::BTreeSet<String> =
            diff.iter().map(|e| e.path.clone()).collect();
        for e in diff.iter_mut() {
            let VfsChangeKind::FileModified { size, .. } = e.kind else {
                continue;
            };
            let Some(names) = self.inos.by_path.names().get(&self.ino(&e.path)) else {
                continue;
            };
            let live = |n: &&String| {
                matches!(
                    self.lookup_entry(n),
                    Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..))
                )
            };
            // Prefer a name the receiver already has (unchanged since the
            // base), else the smallest changed one (it carries the bytes).
            let canon = names
                .iter()
                .filter(live)
                .find(|n| !changed.contains(*n))
                .or_else(|| names.iter().find(live));
            if let Some(c) = canon.filter(|c| **c != e.path) {
                e.kind = VfsChangeKind::Linked {
                    to: c.clone(),
                    size,
                };
            }
        }
    }

    /// Zero-scan dirty path list since `base_snap` (for `justrust` / `jr-cargo` dirty detection).
    pub fn dirty_paths_since(&self, base_snap: &VfsSnapshot) -> Vec<String> {
        self.diff_since(base_snap)
            .into_iter()
            .map(|e| e.path)
            .collect()
    }

    /// Helper to list direct child names of a directory (useful for tests & `getdents64`).
    pub fn list_dir(&self, cwd: &str, raw: &str) -> Result<Vec<String>, VfsError> {
        let dir = Self::normalize_path(cwd, raw)?;
        if !matches!(self.lookup_entry(&dir), Some(OverlayEntry::Dir(_))) {
            return Err(VfsError::NotDir);
        }
        let prefix = if dir == "/" {
            String::from("/")
        } else {
            let mut s = dir.clone();
            s.push('/');
            s
        };
        let mut seen: BTreeMap<String, bool> = BTreeMap::new();
        // Walk from newest (overlay) to oldest (base chain); first decision wins.
        let layers = core::iter::successors(self.base.as_deref(), |layer| layer.parent.as_deref());
        for map in core::iter::once(&self.overlay).chain(layers.map(|l| &l.entries)) {
            for (k, v) in map
                .range(prefix.clone()..)
                .take_while(|(k, _)| k.starts_with(&prefix))
            {
                let rest = &k[prefix.len()..];
                if !rest.is_empty() && !rest.contains('/') {
                    seen.entry(rest.to_string())
                        .or_insert(!matches!(v, OverlayEntry::Whiteout));
                }
            }
        }
        Ok(seen
            .into_iter()
            .filter_map(|(name, alive)| alive.then_some(name))
            .collect())
    }
}

#[cfg(test)]
#[path = "vfs_index_refine.rs"]
mod index_refine;

#[cfg(test)]
mod tests {
    use super::*;

    /// Freeze/drop cycles with `compact` after each drop: the merged view
    /// and delta charges equal an uncompacted twin's at every step, and a
    /// file deleted after a freeze is freed once that snapshot is dropped.
    #[test]
    fn compact_after_drop_preserves_view_and_frees_deleted_files() {
        const N: [&str; 4] = ["/tmp/a", "/tmp/b", "/tmp/c", "/tmp/d"];
        for seed in 1..=100u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let (mut v, mut w) = (VfsState::new(1 << 20), VfsState::new(1 << 20));
            let mut snaps: Vec<(VfsSnapshot, VfsSnapshot)> = Vec::new();
            for step in 0..200 {
                let a = N[rnd(4) as usize];
                let b = N[rnd(4) as usize];
                match rnd(7) {
                    0 | 1 => {
                        let d = alloc::vec![step as u8; rnd(40) as usize];
                        assert_eq!(
                            v.write_file("/", a, &d).is_ok(),
                            w.write_file("/", a, &d).is_ok()
                        );
                    }
                    2 => assert_eq!(v.unlink("/", a).is_ok(), w.unlink("/", a).is_ok()),
                    3 => assert_eq!(
                        v.rename("/", a, b, false).is_ok(),
                        w.rename("/", a, b, false).is_ok()
                    ),
                    4 => snaps.push((v.snapshot(), w.snapshot())),
                    5 if !snaps.is_empty() => {
                        let i = rnd(snaps.len() as u64) as usize;
                        snaps.remove(i);
                        v.compact();
                    }
                    6 if !snaps.is_empty() => {
                        let i = rnd(snaps.len() as u64) as usize;
                        v.rollback(&snaps[i].0);
                        w.rollback(&snaps[i].1);
                    }
                    _ => {}
                }
                for n in N {
                    let (rv, rw) = (v.read_file("/", n).ok(), w.read_file("/", n).ok());
                    assert_eq!(
                        rv.as_deref().map(|f| f.to_vec()),
                        rw.as_deref().map(|f| f.to_vec()),
                        "seed {seed} step {step} {n}"
                    );
                }
                assert_eq!(v.list_dir("/", "/tmp").ok(), w.list_dir("/", "/tmp").ok());
                assert_eq!(v.delta_bytes, w.delta_bytes, "seed {seed} step {step}");
                assert_eq!(
                    v.format_proc_vfs_diff(),
                    w.format_proc_vfs_diff(),
                    "vfs_diff moved: seed {seed} step {step}"
                );
            }
        }
        // A dropped rollback target: the diff baseline alone pinned it.
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/x", &[7; 100]).unwrap();
        v.write_file("/", "/tmp/y", &[8; 10]).unwrap();
        let data = v.read_file("/", "/tmp/x").unwrap();
        let snap = v.snapshot();
        v.rollback(&snap);
        v.unlink("/", "/tmp/x").unwrap();
        v.write_file("/", "/tmp/z", b"new").unwrap();
        let before = v.format_proc_vfs_diff();
        assert!(
            before.contains("R 0 /tmp/x") && before.contains("/tmp/z"),
            "{before}"
        );
        drop(snap);
        assert_eq!(v.compact(), 1, "baseline-only layer not folded");
        assert_eq!(v.format_proc_vfs_diff(), before);
        // The baseline still needs x's old entry to report R; nothing else.
        assert_eq!(Arc::strong_count(&data), 2);
        v.reset_diff_baseline();
        assert_eq!(Arc::strong_count(&data), 1, "reset baseline still pins x");
        // The leak this fixes: freeze, delete, drop the snapshot.
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/x", &[7; 100]).unwrap();
        let data = v.read_file("/", "/tmp/x").unwrap();
        let snap = v.snapshot();
        v.unlink("/", "/tmp/x").unwrap();
        drop(snap);
        assert!(Arc::strong_count(&data) > 1, "the frozen layer pins it");
        assert_eq!(v.compact(), 1);
        assert_eq!(
            Arc::strong_count(&data),
            1,
            "dropped layer still pins the file"
        );
        assert!(v.read_file("/", "/tmp/x").is_err());
        assert!(!v.overlay.contains_key("/tmp/x"), "needless whiteout kept");
    }

    /// K-b3: `compact` work depends on entries touched, not file bytes or
    /// untouched files below the shared layer.
    #[test]
    fn compact_work_independent_of_bytes_and_untouched_files() {
        let work = |bytes: usize, untouched: usize| {
            let mut v = VfsState::new(1 << 30);
            for i in 0..untouched {
                v.write_file("/", &alloc::format!("/tmp/u{i}"), b"u")
                    .unwrap();
            }
            let keep = v.snapshot();
            for i in 0..8 {
                let d = alloc::vec![1u8; bytes];
                v.write_file("/", &alloc::format!("/tmp/f{i}"), &d).unwrap();
            }
            let snap = v.snapshot();
            v.rollback(&snap);
            v.unlink("/", "/tmp/f0").unwrap();
            drop(snap);
            let r = v.compact_counted();
            drop(keep);
            r
        };
        let base = work(1, 4);
        assert_eq!(base.0, 1);
        assert_eq!(work(1 << 16, 4), base);
        assert_eq!(work(1, 4000), base);
    }

    #[test]
    fn failed_writeback_does_not_seal_overlay() {
        let mut v = CowVfs::new(4096);
        v.write_file("/", "/tmp/m", b"pending").unwrap();
        assert!(v
            .snapshot_with_writeback([true, false].into_iter())
            .is_none());
        assert!(!v.inner.lock().overlay.is_empty());
        assert!(v.try_snapshot().is_some());
        assert!(v.inner.lock().overlay.is_empty());
    }

    /// Random link/unlink/rename/write/truncate/snapshot/rollback histories:
    /// `delta_bytes` equals the recomputed sum of charges AND the bytes of
    /// every distinct live inode, each link group counted once (catches a
    /// charge that vanishes with its name while a link keeps the payload).
    #[test]
    fn link_charge_fuzz_delta_matches_live_inodes() {
        const NAMES: [&str; 6] = ["/a", "/b", "/c", "/d", "/e", "/f"];
        for seed in 1..=200u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let mut v = VfsState::new(1 << 20);
            let mut snaps = Vec::new();
            for step in 0..300 {
                let a = NAMES[rnd(6) as usize];
                let b = NAMES[rnd(6) as usize];
                match rnd(8) {
                    0 | 1 => {
                        let len = rnd(64) as usize;
                        let _ = v.write_file("/", a, &alloc::vec![step as u8; len]);
                    }
                    2 => {
                        let _ = v.link("/", a, b);
                    }
                    3 => {
                        let _ = v.unlink("/", a);
                    }
                    4 => {
                        let _ = v.rename("/", a, b, false);
                    }
                    5 => {
                        let _ = v.truncate_file("/", a, rnd(80) as usize);
                    }
                    6 => snaps.push(v.snapshot()),
                    _ => {
                        if !snaps.is_empty() {
                            let k = rnd(snaps.len() as u64) as usize;
                            let s = snaps[k].clone();
                            v.rollback(&s);
                        }
                    }
                }
                let mut sum = 0usize;
                v.charges.0.for_each(|_, c| sum += *c);
                assert_eq!(v.delta_bytes, sum, "seed {seed} step {step}: sum(charges)");
                let mut seen = alloc::collections::BTreeMap::new();
                for n in NAMES {
                    if let Ok(f) = v.read_file("/", n) {
                        seen.insert(v.ino(n), f.len());
                    }
                }
                let live: usize = seen.values().sum();
                assert_eq!(
                    v.delta_bytes, live,
                    "seed {seed} step {step}: live inode bytes"
                );
            }
        }
    }

    /// Per-field answers the old statx/newfstatat paths assembled.
    fn old_view(v: &CowVfs, cwd: &str, raw: &str) -> Option<NodeView> {
        let d = v.is_dir(cwd, raw);
        let s = matches!(v.socket_id(cwd, raw), Ok(Some(_)));
        let len = if d {
            4096
        } else if s {
            0
        } else {
            v.read_file(cwd, raw).ok()?.len() as u64
        };
        let mode = v.st_mode(cwd, raw).ok()?;
        let norm = CowVfs::normalize_path(cwd, raw).ok()?;
        Some(NodeView {
            is_dir: d,
            is_sock: s,
            len,
            mode,
            nlink: v.nlink(&norm),
            ino: v.ino(&norm),
        })
    }

    fn check_all(v: &CowVfs, cwd: &str, paths: &[&str]) {
        for p in paths {
            if let Some(n) = v.stat_node(cwd, p) {
                assert_eq!(Some(n), old_view(v, cwd, p), "stat_node({cwd}, {p})");
            }
        }
    }

    #[test]
    fn stat_node_matches_fields() {
        let mut v = CowVfs::new(1 << 20);
        v.mkdir("/", "/d").unwrap();
        v.mkdir_mode("/", "/d/m", 0o700).unwrap();
        v.write_file("/", "/d/f", b"hello").unwrap();
        v.chmod("/", "/d/f", 0o751).unwrap();
        v.write_file("/", "/d/g", b"").unwrap();
        v.link("/", "/d/f", "/d/h", false).unwrap();
        v.mksock("/", "/d/s", 7).unwrap();
        v.write_file("/", "/gone", b"x").unwrap();
        let snap = v.snapshot();
        let mut v = CowVfs::fork_from(&v, &snap);
        v.unlink("/", "/gone").unwrap();
        v.write_file("/", "/d/g", b"layered").unwrap();
        let ps = [
            "/d",
            "/d/m",
            "/d/f",
            "/d/g",
            "/d/h",
            "/d/s",
            "/gone",
            "/nope",
            "f",
            "./f",
            "../d/f",
            "m",
            "/d/f/",
            "/d/f/x",
            "/d/",
            "",
            "/proc/self/stat",
            "/dev/null",
        ];
        check_all(&v, "/", &ps);
        check_all(&v, "/d", &ps);
        let f = v.stat_node("/", "/d/f").unwrap();
        assert_eq!((f.len, f.mode, f.nlink), (5, 0o100751, 2));
        assert_eq!(f.ino, v.stat_node("/", "/d/h").unwrap().ino);
        assert_eq!(v.stat_node("/", "/d/m").unwrap().mode, 0o040700);
        assert_eq!(v.stat_node("/", "/d/s").unwrap().mode & 0o170000, 0o140000);
        assert_eq!(v.stat_node("/", "/d/g").unwrap().len, 7);
        // Errors and ENOTDIR (trailing slash on a file) stay on the slow path.
        for p in ["/gone", "/nope", "/d/f/", "/d/f/x", ""] {
            assert_eq!(v.stat_node("/", p), None, "{p}");
        }
        assert!(v.read_file("/", "/d/f/x").is_err());
        // Symlinks: followed views equal the target; the link itself is slow path.
        v.symlink(b"f", "/", "/d/l").unwrap();
        v.symlink(b"d", "/", "/dl").unwrap();
        let ps2 = ["/d/l", "/dl/f", "/dl/l", "/dl/../d/f", "/dl/s", "/dl"];
        check_all(&v, "/", &ps2);
        assert_eq!(v.stat_node("/", "/d/l").unwrap().len, 5);
        assert_eq!(v.stat_node("/", "/dl").unwrap().is_dir, true);
        // A bind mount: paths resolve through the mount table.
        let mut m = v.unshare_mounts(false);
        m.mkdir("/", "/mnt").unwrap();
        m.with_mounts(|t| t.bind("/d", "/mnt", false)).unwrap();
        let ps3 = [
            "/mnt",
            "/mnt/f",
            "/mnt/h",
            "/mnt/s",
            "/mnt/l",
            "/mnt/nope",
            "/mnt/f/",
        ];
        check_all(&m, "/", &ps3);
        check_all(&m, "/mnt", &["f", "../mnt/f", "m"]);
        assert_eq!(m.stat_node("/", "/mnt/f").unwrap().len, 5);
        assert_eq!(m.stat_node("/", "/mnt/nope"), None);
    }

    /// cargo/rustc (std available_parallelism) and jemalloc read these on a
    /// rootfs that has no `/sys` directory: the walk must pass through.
    #[test]
    fn synthetic_sys_and_proc_resolve_without_rootfs_dirs() {
        let v = CowVfs::new(1 << 20);
        for p in [
            "/sys/fs/cgroup/cpu.max",
            "/sys/fs/cgroup/cpu.stat",
            "/sys/fs/cgroup/cgroup.controllers",
            "/sys/devices/system/cpu/online",
            "/sys/kernel/mm/transparent_hugepage/enabled",
            "/proc/meminfo",
        ] {
            assert!(v.read_file("/", p).is_ok(), "{p}");
            assert!(v.walk_links("/", p, true).is_ok(), "{p}");
        }
        let mi = v.mountinfo();
        for t in [" / / ", " / /proc ", " / /sys ", " / /sys/fs/cgroup "] {
            assert!(mi.contains(t), "{t:?} in {mi}");
        }
        assert!(mi.lines().all(|l| l.contains(" - ")));
    }

    #[test]
    fn seeded_executables_get_0755_and_userspace_mode_wins() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/elf", b"\x7fELF\x02\x01").unwrap();
        v.write_file("/", "/sh", b"#!/bin/sh\n").unwrap();
        v.write_file("/", "/txt", b"hello").unwrap();
        v.write_file("/", "/e", b"").unwrap();
        assert_eq!(v.file_mode("/", "/elf").unwrap(), 0o755);
        assert_eq!(v.file_mode("/", "/sh").unwrap(), 0o755);
        assert_eq!(v.file_mode("/", "/txt").unwrap(), 0o644);
        assert_eq!(v.file_mode("/", "/e").unwrap(), 0o644);
        // open(O_CREAT, 0644) then write an ELF: Linux keeps 0644.
        v.write_file_mode("/", "/u", &[], 0o644).unwrap();
        v.write_file("/", "/u", b"\x7fELF").unwrap();
        assert_eq!(v.file_mode("/", "/u").unwrap(), 0o644);
    }

    #[test]
    fn inode_ceiling_bounds_zero_byte_names_and_churn() {
        let mut v = VfsState::new(1 << 20);
        v.set_max_inodes(4);
        v.mkdir("/", "/tmp/d").unwrap();
        v.write_file("/", "/tmp/a", b"").unwrap();
        v.mksock("/", "/tmp/s", 1).unwrap();
        v.write_file("/", "/tmp/b", b"x").unwrap();
        assert_eq!(v.inodes(), 4);
        // Fifth name: ENOSPC, on every creation path; rewrite is fine.
        assert_eq!(
            v.write_file("/", "/tmp/c", b""),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(
            v.check_write_quota("/", "/tmp/c", 0),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(v.mkdir("/", "/tmp/e"), Err(VfsError::QuotaExceeded));
        assert_eq!(v.mksock("/", "/tmp/t", 2), Err(VfsError::QuotaExceeded));
        v.write_file("/", "/tmp/b", b"yy").unwrap();
        // Rename churn neither grows the overlay nor leaks charges.
        for i in 0..100 {
            let (f, t) = if i % 2 == 0 {
                ("/tmp/b", "/tmp/z")
            } else {
                ("/tmp/z", "/tmp/b")
            };
            v.rename("/", f, t, false).unwrap();
        }
        assert_eq!(v.inodes(), 4);
        assert_eq!(v.overlay.len(), 4);
        // Removing releases every name; no whiteouts for overlay-only names.
        v.unlink("/", "/tmp/b").unwrap();
        v.unlink("/", "/tmp/a").unwrap();
        v.unlink("/", "/tmp/s").unwrap();
        v.rmdir("/", "/tmp/d").unwrap();
        assert_eq!((v.inodes(), v.delta_bytes(), v.overlay.len()), (0, 0, 0));
    }

    #[test]
    fn copy_up_rename_is_charged_and_base_names_whited_out() {
        let mut v = VfsState::new(1 << 20);
        v.mkdir("/", "/tmp/d").unwrap();
        v.write_file("/", "/tmp/d/x", b"1").unwrap();
        v.write_file("/", "/tmp/d/y", b"2").unwrap();
        let mut c = v.fork();
        c.set_max_inodes(2);
        // Three base names would be copied up: ENOSPC, nothing moved.
        assert_eq!(
            c.rename("/", "/tmp/d", "/tmp/e", false),
            Err(VfsError::QuotaExceeded)
        );
        assert!(c.is_dir("/", "/tmp/d") && c.inodes() == 0);
        c.set_max_inodes(3);
        c.rename("/", "/tmp/d", "/tmp/e", false).unwrap();
        assert_eq!(c.inodes(), 3);
        assert!(!c.is_dir("/", "/tmp/d") && c.is_dir("/", "/tmp/e"));
        assert_eq!(&*c.read_file("/", "/tmp/e/y").unwrap(), b"2");
        assert_eq!(c.usage().max_inodes, 3);
    }
    use super::*;

    #[test]
    fn retained_link_quota_survives_rollback_until_last_reader() {
        let mut v = CowVfs::new(4);
        let origin = v.inner.lock().retention.clone();
        let empty = v.snapshot();
        v.symlink(b"four", "/", "/l").unwrap();
        let saved = v.snapshot();
        let reader = v.readlink("/", "/l").unwrap();
        v.rollback(&empty);
        assert_eq!(v.usage().bytes, 0);
        assert_eq!(origin.used(), (4, 4));
        assert_eq!(v.symlink(b"x", "/", "/retry"), Err(VfsError::QuotaExceeded));
        assert_eq!(v.readlink("/", "/retry"), Err(VfsError::NotFound));
        assert_eq!(v.usage().inodes, 0);
        drop(saved);
        assert_eq!(origin.used(), (4, 4));
        drop(reader);
        assert_eq!(origin.used(), (0, 0));
        v.symlink(b"four", "/", "/retry").unwrap();
        drop(v);
        assert_eq!(origin.used(), (0, 0));
    }

    /// Real symlinks through `CowVfs`: chroot-like containment, Linux
    /// errnos, nofollow ops, snapshot/fork/rollback/diff carry them.
    #[test]
    fn symlinks_contained_and_snapshot_native() {
        let mut v = CowVfs::new(1 << 20);
        assert!(!v.has_links());
        v.mkdir("/", "/w/d").unwrap_err(); // no /w yet
        v.mkdir("/", "/w").unwrap();
        v.mkdir("/", "/w/d").unwrap();
        v.write_file("/", "/w/d/f", b"hi").unwrap();
        v.write_file("/", "/w/top", b"top").unwrap();
        let base = v.snapshot();
        v.symlink(b"d", "/", "/w/l").unwrap();
        v.symlink(b"../../../../w/top", "/", "/w/up").unwrap();
        v.symlink(b"/w/d/f", "/", "/w/abs").unwrap();
        v.symlink(b"loop", "/", "/w/loop").unwrap();
        v.symlink(b"gone", "/", "/w/dangle").unwrap();
        assert!(v.has_links());
        assert_eq!(v.symlink(b"x", "/", "/w/l"), Err(VfsError::AlreadyExists));
        assert_eq!(v.symlink(b"", "/", "/w/e"), Err(VfsError::NotFound));
        assert_eq!(&*v.read_file("/", "/w/l/f").unwrap(), b"hi");
        assert_eq!(&*v.read_file("/w", "l/../top").unwrap(), b"top");
        assert_eq!(&*v.read_file("/", "/w/up").unwrap(), b"top");
        assert_eq!(&*v.read_file("/", "/w/abs").unwrap(), b"hi");
        assert_eq!(v.read_file("/", "/w/loop").unwrap_err(), VfsError::Loop);
        assert_eq!(
            v.read_file("/", "/w/dangle").unwrap_err(),
            VfsError::NotFound
        );
        assert_eq!(v.read_file("/", "/w/top/..").unwrap_err(), VfsError::NotDir);
        assert_eq!(
            v.read_file("/", "/w/no/../top").unwrap_err(),
            VfsError::NotFound
        );
        assert!(v.is_dir("/", "/w/l"));
        assert_eq!(v.st_mode("/", "/w/l").unwrap(), 0o040755);
        assert_eq!(v.lst_mode("/", "/w/l").unwrap(), 0o120777);
        assert_eq!(&*v.readlink("/", "/w/l").unwrap(), b"d");
        assert_eq!(v.readlink("/", "/w/d"), Err(VfsError::InvalidPath));
        assert_eq!(v.resolve_path("/", "/w/l", false).unwrap(), "/w/l");
        assert_eq!(v.resolve_path("/", "/w/l/", false).unwrap(), "/w/d");
        // Writing through a dangling link creates its target.
        v.write_file("/", "/w/dangle", b"new").unwrap();
        assert_eq!(&*v.read_file("/", "/w/gone").unwrap(), b"new");
        // unlink/rename act on the link, not the target.
        v.rename("/", "/w/l", "/w/l2", false).unwrap();
        assert_eq!(&*v.readlink("/", "/w/l2").unwrap(), b"d");
        v.unlink("/", "/w/l2").unwrap();
        assert!(v.is_dir("/", "/w/d"));
        // The diff carries the links; applying it elsewhere reproduces them.
        let diff = v.diff_since(&base);
        assert!(diff.iter().any(|e| e.path == "/w/abs"
            && e.kind
                == VfsChangeKind::SymlinkCreated {
                    target: b"/w/d/f".to_vec()
                }));
        // Fork and rollback keep the slow path wherever links may exist.
        let snap = v.snapshot();
        let f = v.fork();
        assert_eq!(&*f.read_file("/", "/w/abs").unwrap(), b"hi");
        v.rollback(&base);
        assert!(!v.has_links());
        assert_eq!(v.read_file("/", "/w/abs").unwrap_err(), VfsError::NotFound);
        v.rollback(&snap);
        assert_eq!(&*v.read_file("/", "/w/up").unwrap(), b"top");
    }

    #[test]
    fn write_strips_setuid_only_without_cap_fsetid() {
        let mut vfs = CowVfs::new(1 << 20);
        vfs.write_file("/workspace", "su", b"a").unwrap();
        vfs.chmod("/workspace", "su", 0o6755).unwrap();
        vfs.write_file("/workspace", "sg", b"a").unwrap();
        vfs.chmod("/workspace", "sg", 0o2644).unwrap();
        // Tenant root keeps CAP_FSETID: no strip.
        vfs.write_file("/workspace", "su", b"b").unwrap();
        assert_eq!(vfs.file_mode("/workspace", "su").unwrap(), 0o6755);
        // Mapped to a non-root inside id (bwrap --uid 1000): strip S_ISUID,
        // S_ISGID only with group-exec.
        vfs.unshare_user();
        vfs.ns_control_write("/proc/self/uid_map", 0, b"1000 0 1\n")
            .unwrap();
        assert_eq!(vfs.ids().0, 1000);
        vfs.write_range("/workspace", "su", 0, b"c").unwrap();
        assert_eq!(vfs.file_mode("/workspace", "su").unwrap(), 0o755);
        vfs.truncate_file("/workspace", "sg", 0).unwrap();
        assert_eq!(vfs.file_mode("/workspace", "sg").unwrap(), 0o2644);
        vfs.chmod("/workspace", "sg", 0o4710).unwrap();
        vfs.truncate_file("/workspace", "sg", 0).unwrap();
        assert_eq!(vfs.file_mode("/workspace", "sg").unwrap(), 0o710);
    }

    #[test]
    fn chmod_x_bit_round_trips_across_snapshots() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file_mode("/", "/workspace/run.sh", b"#!/bin/sh\n", 0o644)
            .unwrap();
        let plain = v.snapshot();
        v.chmod("/", "/workspace/run.sh", 0o755).unwrap();
        let exec = v.snapshot();
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o755));
        // Rewriting content keeps the mode (Linux keeps the inode).
        v.write_file("/", "/workspace/run.sh", b"#!/bin/sh\nexit 0\n")
            .unwrap();
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o755));
        // A mode-only change shows in the diff; payload pages stay shared.
        let d = v.fork_from(&exec).diff_since(&plain);
        assert_eq!(d.len(), 1);
        v.chmod("/", "/workspace/run.sh", 0o644).unwrap();
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o644));
        v.rollback(&exec);
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o755));
        assert_eq!(
            &*v.read_file("/", "/workspace/run.sh").unwrap(),
            b"#!/bin/sh\n"
        );
        v.rollback(&plain);
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o644));
        let mut f = v.fork_from(&exec);
        assert_eq!(f.file_mode("/", "/workspace/run.sh"), Ok(0o755));
        f.chmod("/", "/workspace/run.sh", 0o4755).unwrap();
        assert_eq!(f.file_mode("/", "/workspace/run.sh"), Ok(0o4755));
        assert_eq!(v.file_mode("/", "/workspace/run.sh"), Ok(0o644));
        assert_eq!(f.chmod("/", "/nope", 0o755), Err(VfsError::NotFound));
        // New files default to 0644.
        v.write_file("/", "/tmp/n", b"x").unwrap();
        assert_eq!(v.file_mode("/", "/tmp/n"), Ok(0o644));
    }

    #[test]
    fn proc_sys_vm_overcommit_memory_reads_linux_default() {
        let vfs = CowVfs::new(1024);
        assert_eq!(
            &*vfs
                .read_file("/", "/proc/sys/vm/overcommit_memory")
                .unwrap(),
            b"0\n"
        );
    }

    #[test]
    fn proc_thp_and_cgroup_read_linux_formats() {
        let vfs = CowVfs::new(1024);
        let thp = "/sys/kernel/mm/transparent_hugepage/enabled";
        assert_eq!(
            &*vfs.read_file("/", thp).unwrap(),
            b"always madvise [never]\n"
        );
        assert_eq!(
            &*vfs.read_file("/", "/proc/self/cgroup").unwrap(),
            b"0::/\n"
        );
    }

    #[test]
    fn share_aliases_namespace_and_fork_isolates() {
        let mut a = CowVfs::new(1024);
        let mut b = a.share();
        assert!(a.same_ns(&b));
        b.write_file("/tmp", "x", b"1").unwrap();
        assert_eq!(&*a.read_file("/tmp", "x").unwrap(), b"1");
        assert_eq!(a.delta_bytes(), 1);
        let mut c = a.fork();
        assert!(!c.same_ns(&a));
        c.write_file("/tmp", "y", b"2").unwrap();
        assert!(b.read_file("/tmp", "y").is_err());
        a.unlink("/tmp", "x").unwrap();
        assert!(b.read_file("/tmp", "x").is_err());
        assert_eq!(&*c.read_file("/tmp", "x").unwrap(), b"1");
    }

    #[test]
    fn rmdir_checks_visible_children_and_preserves_parent_snapshot() {
        let mut base = CowVfs::new(1024);
        base.mkdir("/tmp", "archive").unwrap();
        base.write_file("/tmp/archive", "obj", b"o").unwrap();
        let mut child = base.fork();
        assert_eq!(child.rmdir("/tmp", "archive"), Err(VfsError::NotEmpty));
        child.unlink("/tmp/archive", "obj").unwrap();
        child.rmdir("/tmp", "archive").unwrap();
        assert!(!child.is_dir("/tmp", "archive"));
        assert!(base.is_dir("/tmp", "archive"));
    }

    #[test]
    fn mkdir_requires_existing_parent_directories() {
        let mut v = CowVfs::new(1 << 20);
        v.mkdir("/", "/w").unwrap();
        assert_eq!(v.mkdir("/", "/w/a/b/out"), Err(VfsError::NotFound));
        assert!(!v.is_dir("/", "/w/a/b/out"));
        v.write_file("/", "/w/f", b"x").unwrap();
        assert_eq!(v.mkdir("/", "/w/f/d"), Err(VfsError::NotDir));
        v.mkdir("/", "/w/a").unwrap();
        v.mkdir("/w", "a/b").unwrap();
        assert_eq!(v.mkdir("/", "/w/a/b"), Err(VfsError::AlreadyExists));
        v.rmdir("/", "/w/a/b").unwrap();
        assert_eq!(v.mkdir("/", "/w/a/b/c"), Err(VfsError::NotFound));
    }

    #[test]
    fn rename_subtree_preserves_snapshot_payloads_and_charges() {
        let mut parent = CowVfs::new(6);
        parent.mkdir("/tmp", "tree").unwrap();
        parent.mkdir("/tmp/tree", "sub").unwrap();
        parent.write_file("/tmp/tree/sub", "a", b"abc").unwrap();
        parent.write_file("/tmp/tree", "gone", b"old").unwrap();
        let data = parent.read_file("/tmp/tree/sub", "a").unwrap();
        let mut v = parent.fork();
        v.unlink("/tmp/tree", "gone").unwrap();
        v.write_file("/tmp/tree", "b", b"123456").unwrap();
        v.mkdir("/tmp", "target").unwrap();
        let snap = v.snapshot();
        v.rename("/tmp", "tree", "target", false).unwrap();
        assert!(Arc::ptr_eq(
            &data,
            &v.read_file("/tmp/target/sub", "a").unwrap()
        ));
        assert_eq!(v.read_file("/tmp/tree/sub", "a"), Err(VfsError::NotFound));
        assert_eq!(v.read_file("/tmp/target", "gone"), Err(VfsError::NotFound));
        assert_eq!(v.delta_bytes(), 6);
        v.rename("/tmp/target", "sub/a", "b", false).unwrap();
        assert_eq!(v.delta_bytes(), 0);
        v.rollback(&snap);
        assert_eq!(&*v.read_file("/tmp/tree", "b").unwrap(), b"123456");
        assert_eq!(&*parent.read_file("/tmp/tree", "gone").unwrap(), b"old");
    }

    #[test]
    fn hard_links_share_content_nlink_and_charge_once() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/tmp", "a", &[7u8; 100]).unwrap();
        let used = v.delta_bytes();
        assert_eq!(v.nlink("/tmp/a"), 1);
        v.link("/tmp", "a", "b", false).unwrap();
        assert_eq!(
            v.link("/tmp", "a", "b", false),
            Err(VfsError::AlreadyExists)
        );
        assert_eq!(
            v.link("/", "tmp", "/tmp/d", false),
            Err(VfsError::NotPermitted)
        );
        assert_eq!(v.link("/tmp", "zz", "c", false), Err(VfsError::NotFound));
        assert_eq!((v.nlink("/tmp/a"), v.nlink("/tmp/b")), (2, 2));
        assert_eq!(v.delta_bytes(), used);
        // Write through one name, read through the other (bytes and mode).
        v.write_file("/tmp", "b", b"new").unwrap();
        assert_eq!(*v.read_file("/tmp", "a").unwrap(), *b"new");
        v.chmod("/tmp", "a", 0o600).unwrap();
        assert_eq!(v.file_mode("/tmp", "b").unwrap(), 0o600);
        assert_eq!(v.delta_bytes(), 3);
        // Snapshot keeps the sharing; rollback restores it.
        let snap = v.snapshot();
        v.link("/tmp", "a", "c", false).unwrap();
        assert_eq!(v.nlink("/tmp/b"), 3);
        // Rename onto another name of the same inode is a no-op.
        v.rename("/tmp", "c", "a", false).unwrap();
        assert_eq!(v.nlink("/tmp/a"), 3);
        // Rename-over drops one name; unlink drops another; bytes stay.
        v.write_file("/tmp", "x", b"x").unwrap();
        v.rename("/tmp", "x", "c", false).unwrap();
        assert_eq!(v.nlink("/tmp/a"), 2);
        v.unlink("/tmp", "b").unwrap();
        assert_eq!(v.nlink("/tmp/a"), 1);
        assert_eq!(*v.read_file("/tmp", "a").unwrap(), *b"new");
        assert_eq!(v.delta_bytes(), 4);
        v.write_file("/tmp", "a", b"solo").unwrap();
        assert_eq!(v.read_file("/tmp", "b"), Err(VfsError::NotFound));
        v.unlink("/tmp", "a").unwrap();
        v.unlink("/tmp", "c").unwrap();
        assert_eq!(v.delta_bytes(), 0);
        v.rollback(&snap);
        assert_eq!(v.nlink("/tmp/a"), 2);
        v.write_file("/tmp", "a", b"again").unwrap();
        assert_eq!(*v.read_file("/tmp", "b").unwrap(), *b"again");
        // A fork keeps the sharing independently of the parent.
        let mut f = v.fork();
        f.write_file("/tmp", "b", b"fork").unwrap();
        assert_eq!(*f.read_file("/tmp", "a").unwrap(), *b"fork");
        assert_eq!(*v.read_file("/tmp", "a").unwrap(), *b"again");
    }

    #[test]
    fn ino_stable_shared_by_links_carried_by_rename() {
        let mut v = CowVfs::new(1 << 20);
        v.mkdir("/tmp", "d").unwrap();
        v.write_file("/tmp", "a", b"1").unwrap();
        v.write_file("/tmp", "b", b"2").unwrap();
        v.write_file("/tmp/d", "x", b"3").unwrap();
        let (a, b, x) = (v.ino("/tmp/a"), v.ino("/tmp/b"), v.ino("/tmp/d/x"));
        assert_eq!(a, path_ino("/tmp/a"));
        assert_ne!(a, b);
        // Rewrites keep the number.
        v.write_file("/tmp", "a", b"11").unwrap();
        assert_eq!(v.ino("/tmp/a"), a);
        // Hard link shares it; unlinking the source keeps the link's.
        v.link("/tmp", "a", "l", false).unwrap();
        assert_eq!(v.ino("/tmp/l"), a);
        v.unlink("/tmp", "a").unwrap();
        v.write_file("/tmp", "a", b"new").unwrap();
        assert_ne!(v.ino("/tmp/a"), a);
        assert_eq!(v.ino("/tmp/l"), a);
        // Rename-over: the target takes the source's number; the vacated
        // name never hands its old hash to a new file.
        let snap = v.snapshot();
        v.rename("/tmp", "l", "b", false).unwrap();
        assert_eq!(v.ino("/tmp/b"), a);
        v.write_file("/tmp", "l", b"").unwrap();
        assert!(![a, b].contains(&v.ino("/tmp/l")));
        // Directory rename carries descendants.
        v.rename("/tmp", "d", "e", false).unwrap();
        assert_eq!(v.ino("/tmp/e/x"), x);
        v.mkdir("/tmp", "d").unwrap();
        v.write_file("/tmp/d", "x", b"").unwrap();
        assert_ne!(v.ino("/tmp/d/x"), x);
        // Rollback restores the numbering of the snapshot.
        v.rollback(&snap);
        assert_eq!(v.ino("/tmp/l"), a);
        assert_eq!(v.ino("/tmp/b"), b);
        assert_eq!(v.ino("/tmp/d/x"), x);
    }

    #[test]
    fn rename_errors_do_not_touch_names_or_quota() {
        let mut v = CowVfs::new(3);
        v.mkdir("/tmp", "dir").unwrap();
        v.write_file("/tmp/dir", "f", b"x").unwrap();
        v.write_file("/tmp", "file", b"xy").unwrap();
        v.mkdir("/tmp", "other").unwrap();
        let snap = v.snapshot();
        for (a, b, exclusive, err) in [
            ("other", "dir", false, -39),
            ("dir", "dir/new", false, -22),
            ("file", "dir", false, -21),
            ("dir", "file", false, -20),
            ("file", "other", true, -17),
            ("file", "file", true, -17),
            ("file", "file/sub", false, -20),
            ("file", "missing/sub", false, -2),
            ("missing", "new", false, -2),
            ("/", "new", false, -16),
        ] {
            assert_eq!(
                v.rename("/tmp", a, b, exclusive).unwrap_err().to_errno(),
                err
            );
        }
        v.rename("/tmp", "file", "file", false).unwrap();
        assert!(v.diff_since(&snap).is_empty());
        assert_eq!(v.delta_bytes(), 3);
    }

    #[test]
    fn path_normalization_never_escapes_root() {
        assert_eq!(
            CowVfs::normalize_path("/workspace", "../../../etc/passwd").unwrap(),
            "/etc/passwd"
        );
        assert_eq!(
            CowVfs::normalize_path("/workspace/a/b", "../../c/./d").unwrap(),
            "/workspace/c/d"
        );
        assert_eq!(CowVfs::normalize_path("/", "../../..").unwrap(), "/");
    }

    /// Exhaustive bounded model check of the production `normalize_path`:
    /// every raw path up to 7 bytes over the hostile alphabet `/ . a`, against
    /// several canonical cwds / dirfd bases.
    #[test]
    fn normalize_path_contained_exhaustive() {
        let alphabet = [b'/', b'.', b'a'];
        let bases = ["/", "/workspace", "/workspace/a/b", "/a"];
        let mut raw = Vec::new();
        for len in 0..=7u32 {
            for mut n in 0..3usize.pow(len) {
                raw.clear();
                for _ in 0..len {
                    raw.push(alphabet[n % 3]);
                    n /= 3;
                }
                let raw = core::str::from_utf8(&raw).unwrap();
                for base in bases {
                    proof_support::check_normalize(base, raw, true);
                }
            }
        }
    }

    #[test]
    fn symlink_free_parent_walk_checks_cancelled_component() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/workspace/existing", b"ok").unwrap();
        for (prefix, errno) in [("missing", -2), ("existing", -20)] {
            let path = alloc::format!("{prefix}/../existing");
            assert_eq!(
                v.read_file("/workspace", &path).unwrap_err().to_errno(),
                errno
            );
        }
        assert_eq!(
            &*v.read_file("/", "/workspace/../workspace/existing")
                .unwrap(),
            b"ok"
        );
    }

    #[test]
    fn symlink_free_lookup_preserves_directory_requirement() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/workspace", "item.txt", b"ok").unwrap();
        for path in ["item.txt/", "item.txt//", "item.txt/.", "item.txt/./."] {
            assert_eq!(
                v.read_file("/workspace", path).unwrap_err(),
                VfsError::NotDir
            );
        }
        assert_eq!(
            v.read_file("/workspace", "absent/.").unwrap_err(),
            VfsError::NotFound
        );
        assert_eq!(&*v.read_file("/workspace", "./item.txt").unwrap(), b"ok");
    }

    #[test]
    fn normalize_path_linux_errnos() {
        let long = "x".repeat(NAME_MAX + 1);
        let ok = "x".repeat(NAME_MAX);
        assert_eq!(CowVfs::normalize_path("/", "").unwrap_err().to_errno(), -2);
        assert_eq!(
            CowVfs::normalize_path("/", &long).unwrap_err().to_errno(),
            -36
        );
        // Linux rejects the long component before `..` can cancel it.
        let cancelled = alloc::format!("/{long}/..");
        assert_eq!(
            CowVfs::normalize_path("/", &cancelled)
                .unwrap_err()
                .to_errno(),
            -36
        );
        assert!(CowVfs::normalize_path("/", &ok).is_ok());
    }

    #[test]
    fn cow_fork_and_rollback_are_isolated() {
        let mut parent = CowVfs::new(1024 * 1024);
        parent
            .write_file("/workspace", "main.rs", b"fn main() {}")
            .unwrap();
        let snap = parent.snapshot();

        // Fork two independent agent sandboxes in O(1).
        let mut branch_a = parent.fork();
        let mut branch_b = parent.fork();

        branch_a
            .write_file("/workspace", "main.rs", b"fn main() { println!(\"A\"); }")
            .unwrap();
        branch_b.unlink("/workspace", "main.rs").unwrap();

        assert_eq!(
            &*parent.read_file("/workspace", "main.rs").unwrap(),
            b"fn main() {}"
        );
        assert_eq!(
            &*branch_a.read_file("/workspace", "main.rs").unwrap(),
            b"fn main() { println!(\"A\"); }"
        );
        assert_eq!(
            branch_b.read_file("/workspace", "main.rs").unwrap_err(),
            VfsError::NotFound
        );

        // Roll back branch_b to pre-unlink snapshot in O(1).
        branch_b.rollback(&snap);
        assert_eq!(
            &*branch_b.read_file("/workspace", "main.rs").unwrap(),
            b"fn main() {}"
        );
    }

    #[test]
    fn concurrent_appends_select_distinct_ranges_across_aliases() {
        extern crate std;
        let mut v = CowVfs::new(512);
        v.write_file("/tmp", "a", b"").unwrap();
        v.link("/tmp", "a", "b", false).unwrap();
        let barrier = std::sync::Barrier::new(4);
        let writes = std::thread::scope(|scope| {
            let mut threads = Vec::new();
            for id in 0..4u8 {
                let mut peer = v.share();
                let barrier = &barrier;
                threads.push(scope.spawn(move || {
                    barrier.wait();
                    let mut writes = Vec::new();
                    for seq in 0..64u8 {
                        let record = [id, seq];
                        let start = peer
                            .append_range("/tmp", if id % 2 == 0 { "a" } else { "b" }, &record)
                            .unwrap();
                        writes.push((start, record));
                    }
                    writes
                }));
            }
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        let data = v.read_file("/tmp", "a").unwrap().to_vec();
        assert_eq!(data.len(), 512);
        for (start, record) in writes {
            assert_eq!(&data[start..start + 2], &record);
        }
        assert_eq!(v.append_range("/tmp", "b", b""), Ok(512));
        assert_eq!(
            v.append_range("/tmp", "b", b"!"),
            Err(VfsError::QuotaExceeded)
        );
    }

    #[test]
    fn range_write_preserves_aliases_snapshot_and_full_quota() {
        let mut v = CowVfs::new(6);
        v.write_range("/tmp", "a", 2, b"abcd").unwrap();
        v.link("/tmp", "a", "b", false).unwrap();
        let prior = v.fork();
        let mut peer = v.share();
        peer.write_range("/tmp", "b", 2, b"X").unwrap();
        v.write_range("/tmp", "a", 4, b"Y").unwrap();
        assert_eq!(
            peer.write_range("/tmp", "b", 6, b"!"),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(&*v.read_file("/tmp", "b").unwrap(), b"\0\0XbYd");
        assert_eq!(
            v.write_range("/tmp", "a", usize::MAX, b"x"),
            Err(VfsError::InvalidPath)
        );
        assert_eq!(
            v.write_range("/tmp", "a", usize::MAX - 1, b"x"),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(&*prior.read_file("/tmp", "a").unwrap(), b"\0\0abcd");
        assert_eq!(v.delta_bytes(), 6);
    }

    #[test]
    fn truncate_grow_is_charged_before_pages_are_materialised() {
        // P3.1 regression (dispatch fuzzer OOM): ftruncate(fd, ~2^59) used to
        // allocate every zero page before the quota check ran.
        let mut vfs = CowVfs::new(64 * 1024);
        vfs.write_file("/tmp", "f", b"x").unwrap();
        assert_eq!(
            vfs.truncate_file("/tmp", "f", 0x0ae0_e0e0_0a00_0000),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(
            vfs.truncate_file("/tmp", "f", usize::MAX),
            Err(VfsError::QuotaExceeded)
        );
        assert_eq!(vfs.read_file("/tmp", "f").unwrap().len(), 1);
        vfs.truncate_file("/tmp", "f", 8192).unwrap();
        assert_eq!(vfs.delta_bytes(), 8192);
    }

    #[test]
    fn quota_enforcement_blocks_oversized_writes() {
        let mut vfs = CowVfs::new(16);
        vfs.write_file("/tmp", "ok.txt", b"1234567890").unwrap();
        assert_eq!(
            vfs.write_file("/tmp", "too_big.txt", b"1234567890"),
            Err(VfsError::QuotaExceeded)
        );
    }

    #[test]
    fn rename_excludes_metadata_changes_after_resolution() {
        let mut v = CowVfs::new(1 << 20);
        v.mkdir("/", "/view").unwrap();
        v.with_mounts(|m| m.bind("/tmp", "/view", false)).unwrap();
        v.symlink(b"/view", "/", "/alias").unwrap();
        v.write_file("/", "/tmp/a", b"data").unwrap();
        let peer = v.share();
        v.with_rename_paths("/", "/alias/a", "/view/b", |st, src, dst| {
            assert!(peer.mounts.as_ref().unwrap().try_lock().is_none());
            assert!(peer.inner.try_lock().is_none());
            assert_eq!((src, dst), ("/tmp/a", "/tmp/b"));
            st.rename("/", src, dst, false)
        })
        .unwrap();
        assert!(peer.read_file("/", "/tmp/b").is_ok());
        assert!(peer.read_file("/", "/tmp/a").is_err());
    }

    #[test]
    fn fd_handle_resolves_and_acts_under_one_lock() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/a", b"data").unwrap();
        let (key, _tok) = v.open_handle("/tmp/a").unwrap();
        let other = v.share();
        {
            // By construction: the guard that resolved the handle is the
            // one the operation runs under, so no rename (which needs the
            // same lock, from any sharer) can land in between.
            let (g, p) = v.xg_at("/", &key, true, true).unwrap();
            assert_eq!(p, "/tmp/a");
            assert!(other.inner.try_lock().is_none());
            assert!(v.inner.try_lock().is_none());
            assert_eq!(g.resolve_handle(&key).unwrap(), p);
        }
        let mut other = other;
        other.rename("/", "/tmp/a", "/tmp/b", false).unwrap();
        let (_g, p) = v.xg("/", &key, false).unwrap();
        assert_eq!(p, "/tmp/b");
    }

    /// Write + freeze + rollback used to zero `delta_bytes` while the bytes
    /// stayed visible, so repeating it grew the tree past `max_delta_bytes`.
    #[test]
    fn rollback_cycles_cannot_bypass_delta_quota() {
        let mut v = VfsState::new(100);
        for i in 0..10 {
            let r = v.write_file("/", &format!("/f{i}"), &[7u8; 40]);
            let snap = v.snapshot();
            v.rollback(&snap);
            if i >= 2 {
                assert!(r.is_err(), "write {i} beyond the quota accepted");
            }
        }
        assert!(v.usage().bytes <= 100);
    }

    #[test]
    fn rollback_keeps_fds_by_inode_identity() {
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/keep", b"old").unwrap();
        v.write_file("/", "/tmp/moved", b"mv").unwrap();
        let snap = v.snapshot();
        let (keep, _t1) = v.open_handle("/tmp/keep").unwrap();
        v.write_file("/", "/tmp/keep", b"newer").unwrap();
        v.write_file("/", "/tmp/new", b"created").unwrap();
        let (new, _t2) = v.open_handle("/tmp/new").unwrap();
        let (moved, _t3) = v.open_handle("/tmp/moved").unwrap();
        v.rename("/", "/tmp/moved", "/tmp/elsewhere", false)
            .unwrap();
        v.write_file("/", "/tmp/gone", b"zz").unwrap();
        let (gone, _t4) = v.open_handle("/tmp/gone").unwrap();
        v.unlink("/", "/tmp/gone").unwrap();
        v.rollback(&snap);
        // Same inode at the name: the fd stays on it (restored contents).
        assert_eq!(v.resolve_handle(&keep).unwrap(), "/tmp/keep");
        assert_eq!(&*v.read_file("/", "/tmp/keep").unwrap(), b"old");
        // Created, renamed or deleted since: an orphan of today's payload.
        for (k, data, last) in [
            (&new, &b"created"[..], "/tmp/new"),
            (&gone, b"zz", "/tmp/gone"),
        ] {
            let o = v.resolve_handle(k).unwrap();
            assert_eq!(v.nlink(&o), 0, "{last}");
            assert_eq!(&*v.read_file("/", &o).unwrap(), data);
            assert_eq!(v.handle_name(k), Some((String::from(last), true)));
        }
        // Renamed since: its inode is back under the snapshot's name.
        assert_eq!(v.resolve_handle(&moved).unwrap(), "/tmp/moved");
        assert!(v.read_file("/", "/tmp/elsewhere").is_err());
        // The snapshot's own payloads ("old" + "mv") stay charged after the
        // rollback, plus the two orphans.
        assert_eq!(v.usage().bytes, 3 + 2 + 7 + 2);
        drop((_t2, _t3, _t4));
        v.reap();
        assert_eq!(v.usage().bytes, 3 + 2);
    }

    /// K-b3 ghost-counter contract of `rollback_counted`: the work is the
    /// same whether the workspace has 8 or 4000 renamed files (all in the
    /// inode table) and 1 MiB or 64 MiB of data, and within the stated
    /// bound. The fd needs the renamed-name fallback (name and birth name
    /// both absent from the snapshot), the path that used to scan the
    /// whole inode table.
    #[test]
    fn rollback_work_independent_of_workspace() {
        fn run(n: usize, bytes: usize) -> usize {
            let mut v = VfsState::new(usize::MAX);
            let blob = alloc::vec![1u8; bytes / n];
            v.mkdir("/", "/w").unwrap();
            for i in 0..n {
                v.write_file("/", &format!("/w/f{i}"), &blob).unwrap();
                v.rename("/", &format!("/w/f{i}"), &format!("/w/r{i}"), false)
                    .unwrap();
            }
            v.write_file("/", "/w/a", b"x").unwrap();
            let (h, _t) = v.open_handle("/w/a").unwrap();
            v.rename("/", "/w/a", "/w/b", false).unwrap();
            let snap = v.snapshot();
            v.rename("/", "/w/b", "/w/c", false).unwrap();
            assert!(v.inos.by_path.consistent());
            let work = v.rollback_counted(&snap);
            assert_eq!(v.resolve_handle(&h).unwrap(), "/w/b");
            assert!(v.inos.by_path.len() > n);
            // Bound: 0 snapshot orphans + 1 fd * (2 + 0 links + its names).
            let ino = v.ino("/w/b");
            assert!(work <= 2 + v.inos.by_path.paths_of(ino).count(), "{work}");
            work
        }
        assert_eq!(run(8, 1 << 20), run(4000, 64 << 20));
    }

    #[test]
    fn link_groups_stay_within_by_path() {
        let mut v = VfsState::new(1 << 20);
        let within = |v: &VfsState| {
            let b = &v.inos.by_path;
            b.consistent()
                && b.names()
                    .iter()
                    .all(|(i, ns)| ns.iter().all(|p| b.get(p) == Some(i)))
        };
        v.write_file("/", "/a", b"x").unwrap();
        v.link("/", "/a", "/b").unwrap();
        v.link("/", "/b", "/c").unwrap();
        assert!(within(&v) && v.nlink("/a") == 3);
        v.rename("/", "/b", "/d", false).unwrap();
        assert!(within(&v) && v.nlink("/d") == 3);
        v.write_file("/", "/e", b"y").unwrap();
        v.rename("/", "/e", "/c", false).unwrap();
        assert!(within(&v) && v.nlink("/a") == 2);
        v.unlink("/", "/a").unwrap();
        assert!(within(&v) && v.nlink("/d") == 1);
        let ino = v.ino("/d");
        assert!(v.inos.by_path.names().get(&ino).is_none());
    }

    #[test]
    fn by_path_reverse_index_stays_consistent() {
        let mut b = ByPath::default();
        b.insert("/a".into(), 3);
        b.insert("/b".into(), 3);
        b.insert("/a".into(), 5);
        assert!(b.consistent());
        assert_eq!(b.paths_of(3).collect::<Vec<_>>(), ["/b"]);
        b.insert("/c".into(), 0);
        b.insert("/d".into(), 0);
        let mut k = 100;
        b.reissue(0, || {
            k += 2;
            k
        });
        assert!(b.consistent() && b.paths_of(0).next().is_none());
        assert_eq!((b.get("/c"), b.get("/d")), (Some(&102), Some(&104)));
    }

    #[test]
    fn open_handle_follows_rename_and_keeps_unlinked_data_charged() {
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/a", &[7u8; 8192]).unwrap();
        let (key, tok) = v.open_handle("/tmp/a").unwrap();
        v.rename("/", "/tmp/a", "/tmp/b", false).unwrap();
        assert_eq!(v.resolve_handle(&key).unwrap(), "/tmp/b");
        let charged = v.usage().bytes;
        v.unlink("/", "/tmp/b").unwrap();
        assert!(v.read_file("/", "/tmp/b").is_err());
        let orphan = v.resolve_handle(&key).unwrap();
        assert_eq!(v.nlink(&orphan), 0);
        v.write_file("/", "/tmp/b", b"new").unwrap();
        assert_ne!(v.ino("/tmp/b"), v.ino(&orphan));
        assert_eq!(v.open_handle("/tmp/b").map(|h| h.0 == key), Some(false));
        v.unlink("/", "/tmp/b").unwrap();
        assert_eq!(v.read_file("/", &orphan).unwrap().len(), 8192);
        v.write_file("/", &orphan, b"x").unwrap();
        assert_eq!(v.read_file("/", &orphan).unwrap().len(), 1);
        assert_eq!(v.handle_name(&key), Some((String::from("/tmp/b"), true)));
        assert!(v
            .list_dir("/", "/")
            .unwrap()
            .iter()
            .all(|n| !n.contains('\0')));
        let snap = v.snapshot();
        assert!(v.diff_since(&snap).is_empty());
        v.write_file("/", &orphan, &[1u8; 8192]).unwrap();
        assert_eq!(v.usage().bytes, charged);
        drop(tok);
        v.reap();
        assert_eq!(v.usage().bytes, 0);
        assert!(v.resolve_handle(&key).is_err());
    }

    #[test]
    fn user_paths_never_reach_fd_handles_or_orphans() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/a", b"secret").unwrap();
        let (key, _tok) = v.open_handle("/tmp/a").unwrap();
        v.unlink("/", "/tmp/a").unwrap();
        let ino = handle_ino(&key).unwrap();
        // Spellings a user can produce (no NUL: syscall paths are C
        // strings) must not name the handle or the orphan.
        for raw in [
            format!("/\\0i/{ino}"),
            format!("/\\0o/{ino}"),
            format!("/ i/{ino}"),
            format!("/i/{ino}"),
            format!("/o/{ino}"),
            format!("/tmp/../\\0o/{ino}"),
        ] {
            assert!(v.read_file("/", &raw).is_err(), "{raw}");
        }
        // Even with a NUL, a relative or non-root spelling stays a name.
        for (cwd, raw) in [
            ("/tmp", format!("\0i/{ino}")),
            ("/", format!("/tmp/\0o/{ino}")),
            ("/", format!("//\0o/{ino}")),
        ] {
            assert!(v.read_file(cwd, &raw).is_err(), "{cwd} {raw:?}");
        }
        assert!(v
            .list_dir("/", "/")
            .unwrap()
            .iter()
            .all(|n| !n.contains('\0')));
    }

    #[test]
    fn snapshot_carries_open_orphans_to_its_fork() {
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/a", &[5u8; 4096]).unwrap();
        let (key, tok) = v.open_handle("/tmp/a").unwrap();
        v.unlink("/", "/tmp/a").unwrap();
        let snap = v.snapshot();
        // The live fd writes on; the snapshot keeps the frozen bytes.
        let orphan = v.resolve_handle(&key).unwrap();
        v.write_file("/", &orphan, b"later").unwrap();
        assert_eq!(snap.orphan_payload(&key).unwrap().0.len(), 4096);
        assert_eq!(snap.handle_name(&key), Some((String::from("/tmp/a"), true)));
        // A fork whose fds re-register reaches the orphan, charged to it.
        let mut f = v.fork_from(&snap);
        let t2 = f.rehold(&key).unwrap();
        assert_eq!(f.usage().bytes, 4096);
        let o2 = f.resolve_handle(&key).unwrap();
        assert_eq!(f.read_file("/", &o2).unwrap().len(), 4096);
        // Closing in the parent does not free the fork's copy, and back.
        drop(tok);
        v.reap();
        assert_eq!(v.usage().bytes, 0);
        assert_eq!(f.read_file("/", &o2).unwrap().len(), 4096);
        drop(t2);
        f.reap();
        assert_eq!(f.usage().bytes, 0);
        // A fork with no fd re-registered drops it; a VFS-only fork too.
        let mut g = v.fork_from(&snap);
        g.reap();
        assert_eq!(g.usage().bytes, 0);
        assert!(v.fork().resolve_handle(&key).is_err());
    }

    #[test]
    fn tmpfile_links_once_unless_excl_and_frees_unnamed() {
        let mut v = VfsState::new(1 << 20);
        v.mkdir("/", "/tmp").ok();
        assert_eq!(
            v.tmpfile("/nope", 0o600, true).err(),
            Some(VfsError::NotFound)
        );
        let (key, tok) = v.tmpfile("/tmp", 0o600, true).unwrap();
        let o = v.resolve_handle(&key).unwrap();
        assert_eq!(v.nlink(&o), 0);
        v.write_file("/", &o, b"abc").unwrap();
        assert!(v.list_dir("/", "/tmp").unwrap().is_empty());
        assert_eq!(v.usage().bytes, 3);
        v.link_handle(&key, "/tmp/n").unwrap();
        assert_eq!(v.read_file("/", "/tmp/n").unwrap().to_vec(), b"abc");
        assert_eq!(v.resolve_handle(&key).unwrap(), "/tmp/n");
        assert_eq!(v.ino("/tmp/n"), handle_ino(&key).unwrap());
        drop(tok);
        v.reap();
        assert_eq!(v.usage().bytes, 3, "named: survives the close");
        // O_EXCL: ENOENT; unnamed close frees it.
        let (k2, t2) = v.tmpfile("/tmp", 0o600, false).unwrap();
        assert_eq!(v.link_handle(&k2, "/tmp/m").err(), Some(VfsError::NotFound));
        let o2 = v.resolve_handle(&k2).unwrap();
        v.write_file("/", &o2, b"zz").unwrap();
        drop(t2);
        v.reap();
        assert_eq!(v.usage().bytes, 3);
    }

    #[test]
    fn orphan_admission_at_counter_limit_is_atomic() {
        // Exercise counter arithmetic without allocating usize::MAX bytes.
        let mut v = VfsState::new(usize::MAX);
        v.delta_bytes = usize::MAX - 1;
        let data = Arc::new(FileData::from_bytes(b"x").unwrap());
        let (_, held) = v.adopt_orphan("/tmp/a", data.clone(), 0o600).unwrap();
        assert_eq!(v.delta_bytes, usize::MAX);
        let before = (v.inodes(), v.open.orphans.len(), v.open.opens.len());
        assert_eq!(
            v.adopt_orphan("/tmp/b", data, 0o600).err(),
            Some(VfsError::QuotaExceeded)
        );
        assert_eq!(v.delta_bytes, usize::MAX);
        assert_eq!(
            (v.inodes(), v.open.orphans.len(), v.open.opens.len()),
            before
        );
        drop(held);
        v.reap();
        assert_eq!(v.delta_bytes, usize::MAX - 1);
    }

    #[test]
    fn open_handle_moves_to_surviving_hard_link() {
        let mut v = VfsState::new(1 << 20);
        v.write_file("/", "/tmp/a", b"abc").unwrap();
        v.link("/", "/tmp/a", "/tmp/b").unwrap();
        let (key, _tok) = v.open_handle("/tmp/a").unwrap();
        v.unlink("/", "/tmp/a").unwrap();
        assert_eq!(v.resolve_handle(&key).unwrap(), "/tmp/b");
        // rename-over orphans the inode once its last name is replaced
        v.write_file("/", "/tmp/c", b"new").unwrap();
        v.rename("/", "/tmp/c", "/tmp/b", false).unwrap();
        let o = v.resolve_handle(&key).unwrap();
        let d = |b: &[u8]| FileData::from_bytes(b).unwrap().digest();
        assert_eq!(v.read_file("/", &o).unwrap().digest(), d(b"abc"));
        assert_eq!(v.read_file("/", "/tmp/b").unwrap().digest(), d(b"new"));
    }

    #[test]
    fn diff_since_tracks_only_net_changes_in_o_changed() {
        let mut vfs = CowVfs::new(1024 * 1024);
        vfs.write_file("/workspace", "unchanged.rs", b"fn keep() {}")
            .unwrap();
        vfs.write_file("/workspace", "modify.rs", b"v1").unwrap();
        vfs.write_file("/workspace", "delete.rs", b"bye").unwrap();
        let base = vfs.snapshot();

        // Modify across multiple intermediate snapshots + active overlay.
        vfs.write_file("/workspace", "modify.rs", b"v2").unwrap();
        let _mid = vfs.snapshot();
        vfs.write_file("/workspace", "modify.rs", b"v3").unwrap();
        vfs.write_file("/workspace", "temp.rs", b"ephemeral")
            .unwrap();
        vfs.unlink("/workspace", "temp.rs").unwrap();
        vfs.unlink("/workspace", "delete.rs").unwrap();
        vfs.mkdir("/workspace", "sub").unwrap();
        // Rewrite with identical bytes -> should not appear dirty.
        vfs.write_file("/workspace", "unchanged.rs", b"fn keep() {}")
            .unwrap();

        let diff = vfs.diff_since(&base);
        assert_eq!(
            diff,
            alloc::vec![
                VfsDiffEntry {
                    path: String::from("/workspace/delete.rs"),
                    kind: VfsChangeKind::Removed,
                },
                VfsDiffEntry {
                    path: String::from("/workspace/modify.rs"),
                    kind: VfsChangeKind::FileModified {
                        digest: CasDigest::of(b"v3"),
                        size: 2,
                        mode: 0o644,
                    },
                },
                VfsDiffEntry {
                    path: String::from("/workspace/sub"),
                    kind: VfsChangeKind::DirCreated { mode: 0o755 },
                },
            ]
        );
        assert_eq!(
            vfs.dirty_paths_since(&base),
            alloc::vec![
                String::from("/workspace/delete.rs"),
                String::from("/workspace/modify.rs"),
                String::from("/workspace/sub"),
            ]
        );
    }

    #[test]
    fn proc_self_vfs_diff_reports_and_resets_dirty_paths() {
        let mut vfs = CowVfs::new(1024 * 1024);
        assert_eq!(&*vfs.read_file("/", "/proc/self/vfs_diff").unwrap(), b"");

        vfs.write_file("/workspace", "lib.rs", b"pub fn x() {}")
            .unwrap();
        vfs.mkdir("/workspace", "src").unwrap();
        let report = vfs.read_file("/", "/proc/self/vfs_diff").unwrap();
        assert_eq!(&*report, b"M 13 /workspace/lib.rs\nD 0 /workspace/src\n");

        // Reset baseline via normal write (no custom syscall needed).
        vfs.write_file("/", "/proc/self/vfs_diff", b"reset\n")
            .unwrap();
        assert_eq!(&*vfs.read_file("/", "/proc/self/vfs_diff").unwrap(), b"");

        // Subsequent unlink shows up cleanly.
        vfs.unlink("/workspace", "lib.rs").unwrap();
        assert_eq!(
            &*vfs.read_file("/", "/proc/self/vfs_diff").unwrap(),
            b"R 0 /workspace/lib.rs\n"
        );
    }
}

/// Byte-level core of `normalize_path` (production code; the Kani harness
/// `prove_normalize_path_contained` targets it directly). Writes the
/// canonical absolute form of `raw` resolved against `cwd` into
/// `out[..n]` and returns `n`: components are appended as `/name`, `..`
/// truncates back to the previous `/` and clamps at the root, so the result
/// can never name anything above `/`. `out` must hold
/// `cwd.len() + raw.len() + 2` bytes; a shorter buffer is `EINVAL`, never a
/// panic. Fixed buffer, no allocation: cheap on the syscall hot path and
/// tractable for CBMC.
pub(crate) fn normalize_bytes(cwd: &[u8], raw: &[u8], out: &mut [u8]) -> Result<usize, VfsError> {
    if raw.is_empty() {
        return Err(VfsError::NotFound);
    }
    if raw.contains(&0) {
        return Err(VfsError::InvalidPath);
    }
    if out.len() < cwd.len() + raw.len() + 2 {
        return Err(VfsError::InvalidPath);
    }
    let mut n = 0;
    if raw[0] != b'/' {
        n = push_components(cwd, out, n, false)?;
    }
    n = push_components(raw, out, n, true)?;
    if n == 0 {
        out[0] = b'/';
        n = 1;
    }
    Ok(n)
}

fn push_components(
    path: &[u8],
    out: &mut [u8],
    mut n: usize,
    check_len: bool,
) -> Result<usize, VfsError> {
    let mut start = 0;
    let mut i = 0;
    while i <= path.len() {
        if i == path.len() || path[i] == b'/' {
            let len = i - start;
            if check_len && len > NAME_MAX {
                return Err(VfsError::NameTooLong);
            }
            let dot = len >= 1 && path[start] == b'.';
            if len == 2 && dot && path[start + 1] == b'.' {
                while n > 0 && out[n - 1] != b'/' {
                    n -= 1;
                }
                n = n.saturating_sub(1);
            } else if len != 0 && !(len == 1 && dot) {
                if n + 1 + len > out.len() {
                    return Err(VfsError::InvalidPath);
                }
                out[n] = b'/';
                out[n + 1..n + 1 + len].copy_from_slice(&path[start..i]);
                n += 1 + len;
            }
            start = i + 1;
        }
        i += 1;
    }
    Ok(n)
}

/// Shared containment oracle for the host exhaustive test and the Kani
/// harness. Both call the production `VfsState::normalize_path`.
#[cfg(any(test, kani))]
mod proof_support {
    use super::{VfsState, NAME_MAX};

    /// Postconditions of `normalize_path(base, raw)` for a canonical `base`
    /// (a cwd or a dirfd's path):
    /// 1. the result is absolute and canonical: starts with `/`, has no empty,
    ///    `.` or `..` component and no trailing slash, so no later lookup can
    ///    walk above the tenant's namespace root `/`;
    /// 2. it is a fixed point (normalizing it again changes nothing);
    /// 3. a relative path without `..` stays under `base` (dirfd containment);
    ///    an absolute path ignores `base` entirely.
    pub(super) fn check_normalize(base: &str, raw: &str, deep: bool) {
        match VfsState::normalize_path(base, raw) {
            Ok(out) => {
                assert!(out.starts_with('/'));
                if out != "/" {
                    assert!(!out.ends_with('/'));
                    for seg in out[1..].split('/') {
                        assert!(!seg.is_empty() && seg != "." && seg != "..");
                        assert!(seg.len() <= NAME_MAX);
                    }
                }
                if deep {
                    assert_eq!(VfsState::normalize_path("/", &out).as_deref(), Ok(&*out));
                    assert_eq!(VfsState::normalize_path(base, &out).as_deref(), Ok(&*out));
                }
                let has_dotdot = raw.split('/').any(|s| s == "..");
                if !raw.starts_with('/') && !has_dotdot {
                    assert!(
                        out == base
                            || (out.starts_with(base)
                                && (base == "/" || out.as_bytes()[base.len()] == b'/'))
                    );
                }
                if deep && raw.starts_with('/') {
                    assert_eq!(
                        VfsState::normalize_path("/elsewhere", raw).as_deref(),
                        Ok(&*out)
                    );
                }
            }
            Err(_) => {
                assert!(
                    raw.is_empty()
                        || raw.contains('\0')
                        || raw.split('/').any(|s| s.len() > NAME_MAX)
                );
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use crate::mounts::{is_normalized_bytes, is_under_bytes};

    /// Proof (P1.1, symlinks on the wired path): `CowVfs::walk_links`
    /// drives the production `pathwalk::walk` with `walk_node` over overlay
    /// entries. For raw paths of up to 3 bytes over `/ . a`, cwd `/` or
    /// `/a`, and every tree (each lookup yields any entry kind: none,
    /// whiteout, dir, socket, synthetic dir, or a symlink to `/`, `..`,
    /// `/..`, `a`), with up to 2 expansions, a successful walk is canonical
    /// and absolute (`is_normalized_bytes`): never above the tenant root.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_wired_walk_contained() {
        use super::{walk_node, OverlayEntry};
        use crate::pathwalk::walk;
        use alloc::sync::Arc;
        const N: usize = 3;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let mut raw = [0u8; N];
        for b in raw.iter_mut() {
            let c: u8 = kani::any();
            kani::assume(c == b'/' || c == b'.' || c == b'a');
            *b = c;
        }
        let cwd: &[u8] = if kani::any() { b"/" } else { b"/a" };
        let ledger = Arc::new(crate::retained_vfs::RetentionLedger::new(16, 16));
        let entries = [
            OverlayEntry::Whiteout,
            OverlayEntry::Dir(0o755),
            OverlayEntry::Socket(0, 0o755),
            OverlayEntry::Symlink(super::LinkTarget::new(&ledger, b"/").unwrap()),
            OverlayEntry::Symlink(super::LinkTarget::new(&ledger, b"..").unwrap()),
            OverlayEntry::Symlink(super::LinkTarget::new(&ledger, b"/..").unwrap()),
            OverlayEntry::Symlink(super::LinkTarget::new(&ledger, b"a").unwrap()),
        ];
        let mut out = [0u8; 8];
        let mut scratch = [0u8; 8];
        let r = walk(
            cwd,
            &raw[..len],
            kani::any(),
            2,
            |_p| {
                let i: usize = kani::any();
                let e = if i < entries.len() {
                    Some(&entries[i])
                } else {
                    None
                };
                walk_node(e, kani::any())
            },
            &mut out,
            &mut scratch,
        );
        if let Ok(w) = r {
            assert!(w.len <= out.len());
            assert!(is_normalized_bytes(&out[..w.len]));
        }
    }

    /// Proof (P1.1): for every raw path of up to 6 bytes over the hostile
    /// alphabet `/ . a \0` and every canonical base among `/`, `/w`, `/w/a`
    /// (cwd or dirfd path), the production core `normalize_bytes` either
    /// fails with the Linux errno class or yields a path satisfying
    /// `mounts::is_normalized_bytes` (absolute, no empty/`.`/`..` component,
    /// so nothing above the tenant root), and a relative path without `..`
    /// stays `is_under_bytes` its base. Composes with the mount-table proofs.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_normalize_path_contained() {
        const N: usize = 6;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let mut bytes = [0u8; N];
        for b in bytes.iter_mut() {
            let c: u8 = kani::any();
            kani::assume(c == b'/' || c == b'.' || c == b'a' || c == 0);
            *b = c;
        }
        let raw = &bytes[..len];
        let base: &[u8] = match kani::any::<u8>() % 3 {
            0 => b"/",
            1 => b"/w",
            _ => b"/w/a",
        };
        let mut buf = [0u8; 4 + N + 2];
        match super::normalize_bytes(base, raw, &mut buf) {
            Ok(n) => {
                let out = &buf[..n];
                assert!(is_normalized_bytes(out));
                let mut dotdot = false;
                let mut i = 0;
                while i + 1 < len {
                    if raw[i] == b'.'
                        && raw[i + 1] == b'.'
                        && (i == 0 || raw[i - 1] == b'/')
                        && (i + 2 == len || raw[i + 2] == b'/')
                    {
                        dotdot = true;
                    }
                    i += 1;
                }
                if len > 0 && raw[0] != b'/' && !dotdot {
                    assert!(is_under_bytes(out, base));
                }
            }
            Err(e) => assert!(
                (len == 0 && e == super::VfsError::NotFound)
                    || (raw.contains(&0) && e == super::VfsError::InvalidPath)
            ),
        }
    }
}

/// Mode for a file the kernel seeds without one (boot images, workload
/// staging; userspace creation always passes its `open` mode): executables
/// (ELF or `#!` script) are 0755 so `execve` passes the Linux X-bit check,
/// everything else 0644.
fn default_seed_mode(data: &crate::filedata::FileData) -> u16 {
    let mut magic = [0u8; 4];
    let n = data.read_at(0, &mut magic);
    if (n == 4 && magic == *b"\x7fELF") || (n >= 2 && magic[..2] == *b"#!") {
        0o755
    } else {
        0o644
    }
}

#[path = "vfs_portable.rs"]
mod portable;

#[path = "vfs_rooted.rs"]
mod rooted;
pub(crate) use rooted::DirectoryMutation;
pub use rooted::DirectoryPin;

#[path = "by_path.rs"]
mod by_path;
#[path = "rollback_cost.rs"]
mod rollback_cost;
use by_path::{Issue, Store};
#[path = "pin_index.rs"]
mod pin_index;
#[path = "ino_names.rs"]
mod ino_names;
use ino_names::{Groups, Links};
use rollback_cost::{Fds, Probe, Tally};

/// [`Probe`] over a closure (rollback re-homing: is candidate `i` the fd's
/// inode in the restored tree?).
/// The held fds of one rollback ([`Fds`]): fd `k` is `held[k]`, its
/// candidates (current name, birth name, hard links `names(ino)`, then the
/// reverse-index row `paths_of(ino)`; Verus `ino_names`/`by_path`: no name
/// of another inode) are loaded by `begin` and probed in that order.
struct Rehoming<'a> {
    v: &'a mut VfsState,
    held: Vec<(u64, OverlayEntry)>,
    /// Inode of the fd being re-homed and its candidates.
    cur: u64,
    cands: Vec<String>,
    orphans: BTreeMap<String, OverlayEntry>,
    charges: Vec<(String, usize)>,
}

impl Probe for Rehoming<'_> {
    fn probe(&mut self, i: usize) -> bool {
        let n = self.cands[i].as_str();
        let v = &*self.v;
        !n.is_empty()
            && !n.starts_with(ORPHAN_PREFIX)
            && v.ino(n) == self.cur
            && matches!(
                v.lookup_entry(n),
                Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..))
            )
    }
}

impl Fds for Rehoming<'_> {
    fn begin(&mut self, k: usize) -> usize {
        let ino = self.held[k].0;
        let o = &self.v.open.opens[&ino];
        let t = &self.v.inos.by_path;
        self.cur = ino;
        self.cands.clear();
        self.cands.push(o.name.clone());
        self.cands.push(o.born.clone());
        self.cands
            .extend(t.names().get(&ino).into_iter().flatten().cloned());
        // Reverse index: O(log n + hits), not a table scan (K-b3).
        self.cands.extend(t.paths_of(ino).cloned());
        self.cands.len()
    }

    fn finish(&mut self, k: usize, hit: Option<usize>) {
        let ino = self.held[k].0;
        let o = Arc::make_mut(&mut self.v.open)
            .opens
            .get_mut(&ino)
            .expect("held");
        if let Some(i) = hit {
            o.name = core::mem::take(&mut self.cands[i]);
            return;
        }
        // No restored file carries this inode: hold an orphan of the
        // pre-rollback payload (charged unconditionally: rollback cannot
        // fail, later writes see the quota).
        let e = core::mem::replace(&mut self.held[k].1, OverlayEntry::Whiteout);
        let key = format!("{ORPHAN_PREFIX}{ino}");
        let len = match &e {
            OverlayEntry::File(d, _) => d.len(),
            _ => 0,
        };
        let name = core::mem::take(&mut o.name);
        if !name.starts_with(ORPHAN_PREFIX) {
            o.last = name;
        }
        o.name = key.clone();
        self.charges.push((key.clone(), len));
        self.orphans.insert(key, e);
    }
}

/// K-b3 cost contract of the production `VfsState::rollback_counted`,
/// lifted from the host test to Kani. Gated on `rk_kani_long`: CBMC runs
/// out of memory (24 GiB) on the full `VfsState` maps even for a
/// two-file workspace, so this is not yet a discharged proof.
#[cfg(all(kani, rk_kani_long))]
mod kani_rollback_cost {
    use super::VfsState;

    /// For a workspace with an unrelated renamed file (in the inode table
    /// and the reverse index) and an open fd whose file was renamed before
    /// the snapshot and then renamed again, unlinked, or left: the rollback's ghost work is at most
    /// `|snapshot orphans| + 2 + |names(ino)| + |paths_of(ino)|`. The bound
    /// has no term in the workspace size, so a scan of the inode table
    /// (visiting the unrelated names) violates it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_rollback_work_bounded_by_fds() {
        let mut v = VfsState::new(usize::MAX);
        // One unrelated renamed file: in the inode table and the reverse
        // index, so a table scan visits it and exceeds the bound.
        v.write_file("/", "/f", b"d").unwrap();
        v.rename("/", "/f", "/a", false).unwrap();
        v.write_file("/", "/x", b"x").unwrap();
        let (_h, _t) = v.open_handle("/x").unwrap();
        v.rename("/", "/x", "/y", false).unwrap();
        let snap = v.snapshot();
        let ino = v.ino("/y");
        match kani::any::<u8>() {
            0 => v.rename("/", "/y", "/z", false).unwrap(),
            1 => v.unlink("/", "/y").unwrap(),
            _ => {}
        }
        let work = v.rollback_counted(&snap);
        let t = &snap.inos;
        let links = t.by_path.names().get(&ino).map_or(0, |s| s.len());
        let hits = t.by_path.paths_of(ino).count();
        assert!(work <= snap.open.orphans.len() + 2 + links + hits);
    }
}
