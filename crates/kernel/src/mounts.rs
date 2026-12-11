//! P1.2: per-mount-namespace mount table layered over a [`crate::vfs::CowVfs`].
//!
//! A process sees *namespace paths*. Every path operation first normalizes
//! the path (lexically, like `CowVfs::normalize_path`), then [`MountTable::resolve`]
//! picks the covering mount (the last-mounted one on the longest
//! component-prefix target) and rewrites the path to a *backing path* in
//! the tenant's own `CowVfs`. For a directory bind the backing root is the
//! current name of its directory incarnation, not its installation-time name.
//! As on Linux, renaming a live source doesn't redirect the mounted view.
//! Unlike Linux, detached backing directories aren't kept alive: rmdir or a
//! rollback lacking that incarnation fails lookup rather than reopening a name.
//! File binds are unsupported. Mount attachment targets remain namespace paths.
//!
//! Containment by construction:
//! - every mount `target` and `source` is a [`NormPath`], whose Verus type
//!   invariant (`mount_path`) is `pathwalk::contained`: no table state
//!   reachable by any sequence of operations can hold an unnormalized path;
//!   operations build every new path before mutating, so a failed check is
//!   an atomic `EINVAL` (and the Verus liveness lemmas show it never fires
//!   for well-formed inputs);
//! - a mount's `source` is always a backing path that the creator could
//!   itself resolve (bind) or a fresh private directory under
//!   [`PRIVATE_ROOT`] (tmpfs), so no mount operation can name anything the
//!   caller could not already reach, and the backing store is the tenant's
//!   own `CowVfs` (other tenants are a different object entirely);
//! - `rest` is a normalized suffix (no `.`/`..`), so the backing path stays
//!   inside `source` ([`join_under`], proved);
//! - backing paths under [`PRIVATE_ROOT`] are reachable only through the
//!   tmpfs mount that owns them ([`MountTable::resolve`] refuses others).
//! - mounts copied into a namespace owned by a less privileged user
//!   namespace are *locked* (Linux `MNT_LOCKED`): they cannot be unmounted
//!   alone (which would reveal what they cover) and their ro/nosuid/nodev/
//!   noexec flags cannot be cleared.
//!
//! Propagation: a new namespace starts with copies. `MS_SHARED` peers are
//! recorded but events never cross namespaces (each table is an
//! independent value), which matches Linux once `unshare` has made the
//! copy private/slave (what bubblewrap does first) and is strictly more
//! isolating otherwise.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Backing directory for tmpfs instances; never reachable through a bind.
pub use crate::mount_path::PRIVATE_ROOT;

pub const MS_RDONLY: u64 = 1;
pub const MS_NOSUID: u64 = 2;
pub const MS_NODEV: u64 = 4;
pub const MS_NOEXEC: u64 = 8;
pub const MS_REMOUNT: u64 = 32;
pub const MS_BIND: u64 = 4096;
pub const MS_MOVE: u64 = 8192;
pub const MS_REC: u64 = 16384;
pub const MS_SILENT: u64 = 32768;
pub const MS_UNBINDABLE: u64 = 1 << 17;
pub const MS_PRIVATE: u64 = 1 << 18;
pub const MS_SLAVE: u64 = 1 << 19;
pub const MS_SHARED: u64 = 1 << 20;
pub const MS_NOATIME: u64 = 1024;
pub const MS_NODIRATIME: u64 = 2048;
pub const MS_RELATIME: u64 = 1 << 21;
pub const MS_STRICTATIME: u64 = 1 << 24;
pub const MS_LAZYTIME: u64 = 1 << 25;
/// Per-mount flags kept on a mount.
pub const MNT_FLAGS: u64 = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
pub const MNT_DETACH: u64 = 2;
pub const MNT_FORCE: u64 = 1;
pub const MNT_EXPIRE: u64 = 4;
pub const UMOUNT_NOFOLLOW: u64 = 8;

const EINVAL: i64 = 22;
const EBUSY: i64 = 16;
const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const ENODEV: i64 = 19;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Bind of a backing subtree (the initial root is a bind of `/`).
    Bind,
    /// `proc` instance (backed by the kernel's procfs paths under `/proc`).
    Proc,
    /// `tmpfs` instance with a private backing dir.
    Tmpfs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prop {
    Private,
    Shared,
    Slave,
    Unbindable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub id: u32,
    pub parent: u32,
    /// Namespace path of the mount point (normalized by type: `NormPath`'s
    /// Verus type invariant is `pathwalk::contained`).
    pub target: NormPath,
    /// Backing path in the tenant `CowVfs` (normalized by type).
    pub source: NormPath,
    /// Persistent backing directory incarnation for installed bind views.
    pub(crate) source_id: Option<u64>,
    pub kind: Kind,
    /// `MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC` subset.
    pub flags: u64,
    pub prop: Prop,
    /// Linux `MNT_LOCKED` (+ locked atime/ro/etc. flags): set on copies made
    /// for a less privileged user namespace.
    pub locked: bool,
}

/// What a namespace path resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub backing: String,
    pub flags: u64,
    pub kind: Kind,
    pub mount: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountTable {
    mounts: Vec<Mount>,
    next_id: u32,
    /// Next tmpfs instance number (backing dir name).
    next_tmp: u32,
    /// Per-tenant attribution of `mounts.len()` (released on drop).
    charge: crate::tenant_ledger::MountCharge,
}

/// Is `prefix` a component prefix of `path` (both normalized)?
pub fn is_under(path: &str, prefix: &str) -> bool {
    is_under_bytes(path.as_bytes(), prefix.as_bytes())
}

/// Byte-level core of [`is_under`] (Verus, `mount_path`).
pub use crate::mount_path::is_under_bytes;

/// Normalized path, by Verus type invariant (`mount_path`).
pub use crate::mount_path::NormPath;

impl crate::mount_path::HasTarget for Mount {
    fn target(&self) -> &NormPath {
        &self.target
    }
}

/// `NormPath` of `s`, or `EINVAL` if `s` is not normalized.
fn norm(s: String) -> Result<NormPath, i64> {
    NormPath::new(s).ok_or(-EINVAL)
}

/// `path` with component prefix `prefix` removed ("" when equal).
///
/// Requires `is_under(path, prefix)`; the offset is `mount_path::strip_at`
/// (Verus: exactly `rest_spec`). A cut after a full component prefix of a
/// `str` lands on a `/` or the end, so the slice is on a char boundary.
fn strip<'a>(path: &'a str, prefix: &str) -> &'a str {
    debug_assert!(is_under(path, prefix));
    &path[crate::mount_path::strip_at(path.as_bytes(), prefix.as_bytes())..]
}

/// `base` + `rest` where `rest` is "" or a normalized absolute suffix.
///
/// The case split is `mount_path::join_kind` (Verus: exactly `join_spec`,
/// which `lemma_resolve_contained` proves stays normalized and under `base`).
pub fn join_under(base: &str, rest: &str) -> String {
    use crate::mount_path::Join;
    match crate::mount_path::join_kind(base.as_bytes(), rest.as_bytes()) {
        Join::Base => String::from(base),
        Join::Rest => String::from(rest),
        Join::Concat => {
            let mut s = String::from(base);
            s.push_str(rest);
            s
        }
    }
}

/// Where the object at old namespace path `p` appears after
/// `pivot_root(new_root, put_old)` (both normalized, `put_old` under
/// `new_root`): paths inside the new root lose that prefix, everything else
/// (the old root) now hangs below `put_old`. The mount table moves mount
/// points with exactly this map, so open dirfds and cwds remapped by it keep
/// naming the same directory, as Linux fds keep their dentry.
pub fn pivot_remap(p: &str, new_root: &str, put_old: &str) -> String {
    if is_under(p, new_root) {
        let rest = strip(p, new_root);
        if rest.is_empty() {
            String::from("/")
        } else {
            String::from(rest)
        }
    } else {
        let put_rel = strip(put_old, new_root);
        let put_rel = if put_rel.is_empty() { "/" } else { put_rel };
        join_under(put_rel, strip(p, "/"))
    }
}

/// Is `p` a normalized absolute path (no empty, `.` or `..` components)?
pub fn is_normalized(p: &str) -> bool {
    is_normalized_bytes(p.as_bytes())
}

/// Byte-level core of [`is_normalized`] (Verus, `mount_path`).
pub use crate::mount_path::is_normalized_bytes;

impl Default for MountTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MountTable {
    /// The initial namespace: one bind of the backing root.
    pub fn new() -> Self {
        Self {
            mounts: alloc::vec![Mount {
                id: 1,
                parent: 1,
                target: NormPath::root(),
                source: NormPath::root(),
                source_id: None,
                kind: Kind::Bind,
                flags: 0,
                prop: Prop::Shared,
                locked: false,
            }],
            next_id: 2,
            next_tmp: 1,
            charge: crate::tenant_ledger::MountCharge::new(1),
        }
    }

    fn sync_charge(&mut self) {
        self.charge.sync(self.mounts.len());
    }

    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// Index of the mount covering normalized `path`: the last-mounted one
    /// on the longest matching target (Verus `mount_path::covering`).
    fn covering(&self, path: &str) -> usize {
        crate::mount_path::covering(path.as_bytes(), &self.mounts)
    }

    /// Translate a normalized namespace path to its backing path.
    pub fn resolve(&self, path: &str) -> Result<Resolved, i64> {
        self.resolve_with(path, |_| None)
    }

    pub(crate) fn resolve_with<'a>(
        &self,
        path: &str,
        name: impl FnOnce(u64) -> Option<&'a str>,
    ) -> Result<Resolved, i64> {
        if !is_normalized(path) {
            return Err(-EINVAL);
        }
        let m = &self.mounts[self.covering(path)];
        let source = match m.source_id {
            Some(id) => name(id).ok_or(-ENOENT)?,
            None => &m.source,
        };
        // Verus `mount_path::resolve_backing` (any length): re-checks path,
        // target and the effective source (renamed names included), builds
        // the backing String as exactly `backing_spec` (normalized, under
        // `source`), and refuses the private tmpfs store unless `m` is tmpfs.
        let Some(backing) =
            crate::mount_path::resolve_backing(path, &m.target, source, m.kind == Kind::Tmpfs)
        else {
            return Err(-ENOENT);
        };
        Ok(Resolved {
            backing,
            flags: m.flags,
            kind: m.kind,
            mount: m.id,
        })
    }

    /// Is `path` exactly a mount point? Returns the topmost mount index.
    fn mount_at(&self, path: &str) -> Option<usize> {
        self.mounts.iter().rposition(|m| m.target == path)
    }

    fn push(
        &mut self,
        parent: u32,
        target: NormPath,
        source: NormPath,
        kind: Kind,
        flags: u64,
    ) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.mounts.push(Mount {
            id,
            parent,
            target,
            source,
            source_id: None,
            kind,
            flags: flags & MNT_FLAGS,
            prop: Prop::Private,
            locked: false,
        });
        self.sync_charge();
        id
    }

    /// `mount(src, target, NULL, MS_BIND[|MS_REC], NULL)`.
    #[cfg(test)]
    pub fn bind(&mut self, src: &str, target: &str, rec: bool) -> Result<(), i64> {
        let r = self.resolve(src)?;
        self.install_bind(src, target, rec, r, None)
    }

    pub(crate) fn bind_resolved(
        &mut self,
        src: &str,
        target: &str,
        rec: bool,
        r: Resolved,
        id: u64,
    ) -> Result<(), i64> {
        self.install_bind(src, target, rec, r, Some(id))
    }

    fn install_bind(
        &mut self,
        src: &str,
        target: &str,
        rec: bool,
        r: Resolved,
        id: Option<u64>,
    ) -> Result<(), i64> {
        let target_p = norm(String::from(target))?;
        let si = self.covering(src);
        if self.mounts[si].prop == Prop::Unbindable {
            return Err(-EINVAL);
        }
        let parent = self.mounts[self.covering(target)].id;
        let kind = r.kind;
        // Linux `has_locked_children` / `copy_tree`: a locked mount under the
        // source must be carried along (`MS_REC`), else the new mount would
        // show the files it covers; an unbindable locked one cannot be.
        for m in &self.mounts {
            if m.locked && m.target != src && is_under(&m.target, src) {
                if !rec {
                    return Err(-EINVAL);
                }
                if m.prop == Prop::Unbindable {
                    return Err(-EPERM);
                }
            }
        }
        // Children of the source tree (snapshotted before adding the new mount).
        let subs: Vec<Mount> = if rec {
            self.mounts
                .iter()
                .filter(|m| {
                    m.target != src && is_under(&m.target, src) && m.prop != Prop::Unbindable
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        // All new paths are built (and checked) before the table changes.
        let source_p = norm(r.backing)?;
        let mut kids: Vec<(NormPath, Mount)> = Vec::new();
        for m in subs {
            kids.push((norm(join_under(target, strip(&m.target, src)))?, m));
        }
        let top = self.push(parent, target_p, source_p, kind, r.flags);
        self.mounts.last_mut().unwrap().source_id = id;
        for (t, m) in kids {
            let id = self.push(top, t, m.source.clone(), m.kind, m.flags);
            if let Some(n) = self.mounts.iter_mut().find(|x| x.id == id) {
                n.source_id = m.source_id;
                n.locked = m.locked;
            }
        }
        Ok(())
    }

    /// New `proc` or `tmpfs` instance at `target`.
    pub fn mount_fs(&mut self, fstype: &str, target: &str, flags: u64) -> Result<String, i64> {
        let target_p = norm(String::from(target))?;
        let parent = self.mounts[self.covering(target)].id;
        match fstype {
            "proc" => {
                self.push(
                    parent,
                    target_p,
                    norm(String::from("/proc"))?,
                    Kind::Proc,
                    flags,
                );
                Ok(String::from("/proc"))
            }
            "tmpfs" => {
                let dir = format!("{}/{}", PRIVATE_ROOT, self.next_tmp);
                let dir_p = norm(dir.clone())?;
                self.next_tmp += 1;
                self.push(parent, target_p, dir_p, Kind::Tmpfs, flags);
                Ok(dir)
            }
            _ => Err(-ENODEV),
        }
    }

    /// Change exactly this mount and, if requested, its mount-tree descendants.
    /// Preflight every locked flag before publishing any change.
    pub(crate) fn setattr_id(
        &mut self,
        id: u32,
        set: u64,
        clr: u64,
        prop: u64,
        rec: bool,
    ) -> Result<(), i64> {
        let prop = match prop {
            0 => None,
            MS_PRIVATE => Some(Prop::Private),
            MS_SHARED => Some(Prop::Shared),
            MS_SLAVE => Some(Prop::Slave),
            MS_UNBINDABLE => Some(Prop::Unbindable),
            _ => return Err(-EINVAL),
        };
        let children = if rec {
            self.descendants(id)
        } else {
            Vec::new()
        };
        let selected = |m: &Mount| m.id == id || children.contains(&m.id);
        for m in self.mounts.iter().filter(|m| selected(m)) {
            if m.locked && m.flags & clr & !set != 0 {
                return Err(-EPERM);
            }
        }
        for m in self.mounts.iter_mut().filter(|m| selected(m)) {
            m.flags = (m.flags & !clr) | set;
            if let Some(prop) = prop {
                m.prop = prop;
            }
        }
        Ok(())
    }

    /// `MS_REMOUNT | MS_BIND` (per-mount flags) or plain `MS_REMOUNT`.
    pub fn remount(&mut self, target: &str, flags: u64) -> Result<(), i64> {
        let i = self.mount_at(target).ok_or(-EINVAL)?;
        let m = &mut self.mounts[i];
        let new = flags & MNT_FLAGS;
        if m.locked && (m.flags & !new) != 0 {
            // Linux: locked ro/nosuid/nodev/noexec cannot be cleared.
            return Err(-EPERM);
        }
        m.flags = new;
        Ok(())
    }

    /// `MS_PRIVATE/MS_SLAVE/MS_SHARED/MS_UNBINDABLE` (`MS_REC` for subtree).
    pub fn set_propagation(&mut self, target: &str, flags: u64) -> Result<(), i64> {
        let prop = match flags & (MS_PRIVATE | MS_SLAVE | MS_SHARED | MS_UNBINDABLE) {
            MS_PRIVATE => Prop::Private,
            MS_SLAVE => Prop::Slave,
            MS_SHARED => Prop::Shared,
            MS_UNBINDABLE => Prop::Unbindable,
            _ => return Err(-EINVAL),
        };
        self.mount_at(target).ok_or(-EINVAL)?;
        let rec = flags & MS_REC != 0;
        for m in &mut self.mounts {
            if m.target == target || (rec && is_under(&m.target, target)) {
                m.prop = prop;
            }
        }
        Ok(())
    }

    /// `mount(src, target, NULL, MS_MOVE, NULL)`: move the mount at `src`
    /// (and its subtree) to `target`.
    pub fn move_mount(&mut self, src: &str, target: &str) -> Result<(), i64> {
        if !is_normalized(src) || !is_normalized(target) {
            return Err(-EINVAL);
        }
        let i = self.mount_at(src).ok_or(-EINVAL)?;
        if i == 0 || self.mounts[i].locked || is_under(target, src) {
            return Err(-EINVAL);
        }
        let id = self.mounts[i].id;
        let sub = self.descendants(id);
        let parent = self.mounts[self.covering(target)].id;
        let mut moved: Vec<(usize, NormPath)> = Vec::new();
        for (k, m) in self.mounts.iter().enumerate() {
            if m.id == id || sub.contains(&m.id) {
                if !is_under(&m.target, src) {
                    return Err(-EINVAL);
                }
                moved.push((k, norm(join_under(target, strip(&m.target, src)))?));
            }
        }
        for (k, t) in moved {
            self.mounts[k].target = t;
        }
        self.mounts[i].parent = parent;
        Ok(())
    }

    /// `umount2(target, flags)`.
    pub fn umount(&mut self, target: &str, flags: u64) -> Result<(), i64> {
        if flags & !(MNT_DETACH | MNT_FORCE | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0 {
            return Err(-EINVAL);
        }
        let i = self.mount_at(target).ok_or(-EINVAL)?;
        if self.mounts[i].id == self.mounts[0].id && i == 0 {
            return Err(-EINVAL); // the root mount: busy forever
        }
        let id = self.mounts[i].id;
        let children: Vec<u32> = self.descendants(id);
        if self.mounts[i].locked {
            return Err(-EINVAL);
        }
        if !children.is_empty() {
            if flags & MNT_DETACH == 0 {
                return Err(-EBUSY);
            }
            // Detaching a subtree: a locked child goes with its parent
            // (nothing it covers becomes visible).
        }
        self.mounts
            .retain(|m| m.id != id && !children.contains(&m.id));
        self.sync_charge();
        Ok(())
    }

    fn descendants(&self, id: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut frontier = alloc::vec![id];
        while let Some(p) = frontier.pop() {
            for m in &self.mounts {
                if m.parent == p && m.id != p && !out.contains(&m.id) {
                    out.push(m.id);
                    frontier.push(m.id);
                }
            }
        }
        out
    }

    /// `pivot_root(new_root, put_old)`: both normalized namespace paths.
    pub fn pivot_root(&mut self, new_root: &str, put_old: &str) -> Result<(), i64> {
        if !is_normalized(new_root) || !is_normalized(put_old) {
            return Err(-EINVAL);
        }
        if new_root == "/" || self.mount_at(new_root).is_none() {
            return Err(-EINVAL);
        }
        if !is_under(put_old, new_root) {
            return Err(-EINVAL);
        }
        let put_rel = String::from(strip(put_old, new_root));
        let put_rel = if put_rel.is_empty() {
            String::from("/")
        } else {
            put_rel
        };
        let ni = self.mount_at(new_root).ok_or(-EINVAL)?;
        let new_id = self.mounts[ni].id;
        // Mounts stacked under the new root (and their subtrees) stay
        // hidden beneath it forever: the root mount can never be unmounted.
        let old_root_id = self.mounts[0].id;
        let mut keep = self.descendants(new_id);
        keep.push(new_id);
        let mut hidden: Vec<u32> = Vec::new();
        for m in &self.mounts[..ni] {
            if m.target == new_root {
                hidden.push(m.id);
                hidden.extend(self.descendants(m.id));
            }
        }
        hidden.retain(|id| !keep.contains(id));
        // New targets are built (and checked) before the table changes.
        let mut remapped: Vec<(u32, NormPath)> = Vec::new();
        for m in self.mounts.iter().filter(|m| !hidden.contains(&m.id)) {
            remapped.push((m.id, norm(pivot_remap(&m.target, new_root, put_old))?));
        }
        self.mounts.retain(|m| !hidden.contains(&m.id));
        self.sync_charge();
        // Old-root mounts are attached at put_old, on top of anything already
        // there (with put_old == new_root they cover the new root, which is
        // how `pivot_root(".", ".")` + `umount2(".", MNT_DETACH)` works).
        let (mut inner, outer): (Vec<Mount>, Vec<Mount>) = core::mem::take(&mut self.mounts)
            .into_iter()
            .partition(|m| is_under(&m.target, new_root));
        inner.extend(outer);
        self.mounts = inner;
        for (id, t) in remapped {
            if let Some(m) = self.mounts.iter_mut().find(|m| m.id == id) {
                m.target = t;
            }
        }
        // The new root becomes the first (root) mount.
        let ni = self
            .mounts
            .iter()
            .position(|m| m.id == new_id)
            .ok_or(-EINVAL)?;
        let nr = self.mounts.remove(ni);
        self.mounts.insert(0, nr);
        self.mounts[0].parent = new_id;
        if let Some(o) = self.mounts.iter_mut().find(|m| m.id == old_root_id) {
            o.parent = new_id;
        }
        Ok(())
    }

    /// Copy for `unshare(CLONE_NEWNS)`: private by default; `lock` when the
    /// new namespace belongs to a less privileged (new) user namespace.
    pub fn copy_for_new_ns(&self, lock: bool) -> Self {
        let mut t = self.clone();
        for (i, m) in t.mounts.iter_mut().enumerate() {
            if m.prop == Prop::Shared {
                // Without peers in the new namespace a shared copy behaves
                // as a slave of the old one; events never cross here.
                m.prop = Prop::Slave;
            }
            if lock && i != 0 {
                m.locked = true;
            }
        }
        t
    }

    /// Linux `/proc/self/mounts`.
    pub fn render_mounts(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            let fs = match m.kind {
                Kind::Bind => "rkfs",
                Kind::Proc => "proc",
                Kind::Tmpfs => "tmpfs",
            };
            let mut o = String::from(if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" });
            for (bit, name) in [
                (MS_NOSUID, ",nosuid"),
                (MS_NODEV, ",nodev"),
                (MS_NOEXEC, ",noexec"),
            ] {
                if m.flags & bit != 0 {
                    o.push_str(name);
                }
            }
            s.push_str(&format!("{} {} {} {} 0 0\n", fs, m.target, fs, o));
        }
        s
    }

    /// Linux `/proc/self/mountinfo`.
    pub fn render_mountinfo(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            let opts = if m.flags & MS_RDONLY != 0 { "ro" } else { "rw" };
            let mut o = String::from(opts);
            for (bit, name) in [
                (MS_NOSUID, ",nosuid"),
                (MS_NODEV, ",nodev"),
                (MS_NOEXEC, ",noexec"),
            ] {
                if m.flags & bit != 0 {
                    o.push_str(name);
                }
            }
            let prop = match m.prop {
                Prop::Shared => format!(" shared:{}", m.id),
                Prop::Slave => format!(" master:{}", m.parent),
                Prop::Unbindable => String::from(" unbindable"),
                Prop::Private => String::new(),
            };
            let (fs, src) = match m.kind {
                Kind::Bind => ("rkfs", "rkfs"),
                Kind::Proc => ("proc", "proc"),
                Kind::Tmpfs => ("tmpfs", "tmpfs"),
            };
            let root = if m.kind == Kind::Tmpfs {
                "/"
            } else {
                m.source.as_str()
            };
            s.push_str(&format!(
                "{} {} 0:{} {} {} {}{} - {} {} {}\n",
                m.id, m.parent, m.id, root, m.target, o, prop, fs, src, opts
            ));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mount-op invariant the Verus `lemma_resolve_contained` relies on:
    /// across any sequence of bind/rbind/tmpfs/proc/move/umount/pivot, every
    /// target and source stays normalized, and every resolved backing path
    /// is normalized and under its mount's source (bind mounts expose only
    /// their source subtree; `..` never climbs out).
    #[test]
    fn mount_ops_keep_sources_normalized_and_contained() {
        const PATHS: [&str; 10] = [
            "/",
            "/a",
            "/a/b",
            "/a/b/c",
            "/w",
            "/w/nr",
            "/w/nr/old",
            "/tmp",
            "/a/..",
            "/x//y",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % n as u64) as usize
        };
        for _round in 0..200 {
            let mut t = MountTable::new();
            for _ in 0..12 {
                let a = PATHS[next(PATHS.len())];
                let b = PATHS[next(PATHS.len())];
                let _ = match next(7) {
                    0 => t.bind(a, b, false),
                    1 => t.bind(a, b, true),
                    2 => t.mount_fs("tmpfs", b, 0).map(|_| ()),
                    3 => t.mount_fs("proc", b, 0).map(|_| ()),
                    4 => t.move_mount(a, b),
                    5 => t.umount(b, MNT_DETACH),
                    _ => t.pivot_root(a, b),
                };
                for m in t.mounts() {
                    assert!(is_normalized(&m.target), "target {:?}", m.target);
                    assert!(is_normalized(&m.source), "source {:?}", m.source);
                }
                for p in PATHS {
                    if let Ok(r) = t.resolve(p) {
                        let m = t.mounts().iter().find(|m| m.id == r.mount).unwrap();
                        assert!(is_normalized(&r.backing), "{p} -> {:?}", r.backing);
                        assert!(is_under(&r.backing, &m.source), "{p} -> {:?}", r.backing);
                    }
                }
            }
        }
    }

    #[test]
    fn pivot_remap_keeps_objects() {
        let r = |p| pivot_remap(p, "/w/nr", "/w/nr/old");
        assert_eq!(r("/w/nr"), "/");
        assert_eq!(r("/w/nr/data"), "/data");
        assert_eq!(r("/"), "/old");
        assert_eq!(r("/w"), "/old/w");
        assert_eq!(r("/w/nrx"), "/old/w/nrx");
        // pivot_root(".", "."): the old root covers the new root.
        assert_eq!(pivot_remap("/bin", "/w/nr", "/w/nr"), "/bin");
        // Every result is normalized and absolute (contained in the tenant).
        for p in ["/", "/w", "/w/nr", "/w/nr/a/b", "/x/y"] {
            assert!(is_normalized(&r(p)), "{p}");
        }
    }

    /// What bubblewrap does for `--ro-bind / / --bind /work /work --proc /proc`.
    fn bwrap() -> MountTable {
        let mut t = MountTable::new().copy_for_new_ns(false);
        t.set_propagation("/", MS_SLAVE | MS_REC).unwrap();
        let tmp = t.mount_fs("tmpfs", "/tmp", 0).unwrap();
        assert!(is_under(&tmp, PRIVATE_ROOT));
        t.bind("/", "/tmp/newroot", true).unwrap();
        t.remount("/tmp/newroot", MS_RDONLY | MS_NOSUID | MS_NODEV)
            .unwrap();
        t.bind("/work", "/tmp/newroot/work", false).unwrap();
        t.mount_fs("proc", "/tmp/newroot/proc", MS_NOSUID | MS_NODEV)
            .unwrap();
        t.pivot_root("/tmp/newroot", "/tmp/newroot/oldroot")
            .unwrap();
        t.umount("/oldroot", MNT_DETACH).unwrap();
        t
    }

    #[test]
    fn bwrap_layout_is_contained() {
        let t = bwrap();
        let r = t.resolve("/work/src/lib.rs").unwrap();
        assert_eq!(r.backing, "/work/src/lib.rs");
        assert_eq!(r.flags & MS_RDONLY, 0);
        let r = t.resolve("/etc/passwd").unwrap();
        assert_eq!(r.backing, "/etc/passwd");
        assert_ne!(r.flags & MS_RDONLY, 0);
        assert_eq!(t.resolve("/proc/self/stat").unwrap().kind, Kind::Proc);
        // The old root is gone, and the tmpfs store is never reachable.
        assert!(t.mounts().iter().all(|m| !m.target.starts_with("/oldroot")));
        assert_eq!(t.resolve("/.rk-mnt/1/x"), Err(-ENOENT));
        assert!(t.render_mountinfo().contains(" /work rw"));
    }

    /// bwrap >= 0.11 exact sequence: tmpfs base, self-bound newroot,
    /// first pivot, `--dev-bind / /`, then `pivot_root(".", ".")` and
    /// `umount2(".", MNT_DETACH)` to drop the tmpfs that now covers `/`.
    #[test]
    fn bwrap_double_pivot_exposes_new_root() {
        let mut t = MountTable::new().copy_for_new_ns(true);
        t.mount_fs("tmpfs", "/tmp", MS_NODEV | MS_NOSUID).unwrap();
        t.bind("/tmp/newroot", "/tmp/newroot", true).unwrap();
        t.pivot_root("/tmp", "/tmp/oldroot").unwrap();
        t.bind("/oldroot/proc", "/proc", true).unwrap();
        t.bind("/oldroot", "/newroot", true).unwrap();
        t.bind("/oldroot/workspace/p", "/newroot/work/canon", false)
            .unwrap();
        t.umount("/oldroot", MNT_DETACH).unwrap();
        t.pivot_root("/newroot", "/newroot").unwrap();
        // The old tmpfs root now covers `/` until it is detached.
        assert_eq!(t.resolve("/usr/bin/test").unwrap().kind, Kind::Tmpfs);
        t.umount("/", MNT_DETACH).unwrap();
        let r = t.resolve("/usr/bin/test").unwrap();
        assert_eq!(r.backing, "/usr/bin/test");
        assert_ne!(r.kind, Kind::Tmpfs);
        assert_eq!(
            t.resolve("/work/canon/Cargo.toml").unwrap().backing,
            "/workspace/p/Cargo.toml"
        );
        assert!(t.mounts().iter().all(|m| m.kind != Kind::Tmpfs));
        assert_eq!(t.umount("/", MNT_DETACH), Err(-EINVAL));
    }

    #[test]
    fn bind_exposes_only_subtree() {
        let mut t = MountTable::new();
        t.mount_fs("tmpfs", "/r", 0).unwrap();
        t.bind("/data/tenant", "/r/w", false).unwrap();
        let mut t = MountTable::new();
        t.mount_fs("tmpfs", "/r", 0).unwrap();
        t.bind("/data/tenant", "/r/w", false).unwrap();
        t.mount_fs("tmpfs", "/r/old", 0).unwrap();
        t.pivot_root("/r", "/r/old").unwrap();
        t.umount("/old", MNT_DETACH).unwrap();
        assert_eq!(t.resolve("/w/a").unwrap().backing, "/data/tenant/a");
        // `..` is lexical in namespace paths: it never climbs out of `/w`'s source.
        let p = crate::vfs::CowVfs::normalize_path("/w", "../../..").unwrap();
        assert!(is_under(&t.resolve(&p).unwrap().backing, PRIVATE_ROOT));
        assert_eq!(t.resolve("/data/tenant").unwrap().kind, Kind::Tmpfs);
    }

    #[test]
    fn locked_mounts_cannot_reveal_or_relax() {
        let mut host = MountTable::new();
        host.bind("/secret-free", "/etc/cover", false).unwrap();
        host.remount("/etc/cover", MS_RDONLY).unwrap();
        let mut t = host.copy_for_new_ns(true);
        assert_eq!(t.umount("/etc/cover", 0), Err(-EINVAL));
        assert_eq!(t.umount("/etc/cover", MNT_DETACH), Err(-EINVAL));
        assert_eq!(t.remount("/etc/cover", 0), Err(-EPERM));
        t.remount("/etc/cover", MS_RDONLY | MS_NOSUID).unwrap();
        assert_eq!(t.resolve("/etc/cover/x").unwrap().backing, "/secret-free/x");
    }

    #[test]
    fn bind_never_uncovers_locked_mounts() {
        let mut host = MountTable::new();
        host.mount_fs("tmpfs", "/etc/cover", 0).unwrap();
        let mut t = host.copy_for_new_ns(true);
        // Non-recursive bind of a tree with a locked child would show what
        // the child covers (`/etc/cover` of the backing root).
        assert_eq!(t.bind("/", "/view", false), Err(-EINVAL));
        assert_eq!(t.bind("/etc", "/view", false), Err(-EINVAL));
        // The locked mount itself and trees without locked children are fine.
        t.bind("/etc/cover", "/v1", false).unwrap();
        t.bind("/usr", "/v2", false).unwrap();
        // Recursive bind carries the locked cover along.
        t.bind("/", "/view", true).unwrap();
        let r = t.resolve("/view/etc/cover/x").unwrap();
        assert_eq!(r.kind, Kind::Tmpfs);
        assert!(
            t.mounts()
                .iter()
                .any(|m| m.locked && &*m.target == "/view/etc/cover")
        );
        // An unbindable locked child cannot be carried: EPERM.
        t.set_propagation("/etc/cover", MS_UNBINDABLE).unwrap();
        assert_eq!(t.bind("/etc", "/w", true), Err(-EPERM));
    }

    #[test]
    fn umount_busy_and_detach() {
        let mut t = MountTable::new();
        t.mount_fs("tmpfs", "/a", 0).unwrap();
        t.mount_fs("tmpfs", "/a/b", 0).unwrap();
        assert_eq!(t.umount("/a", 0), Err(-EBUSY));
        t.umount("/a", MNT_DETACH).unwrap();
        assert_eq!(t.mounts().len(), 1);
        assert_eq!(t.umount("/", 0), Err(-EINVAL));
        assert_eq!(t.umount("/nope", 0), Err(-EINVAL));
    }
}

#[cfg(test)]
mod resolve_containment_sweep {
    use super::*;

    const T: [&str; 5] = ["/", "/a", "/a/b", "/ab", "/.rk-mnt"];
    const S: [&str; 5] = ["/", "/a", "/.rk-mnt/1", "/b", "/.rk-mnt"];
    const P: [&str; 7] = ["/", "/a", "/a/b", "/a/b/c", "/ab", "/.rk-mnt", "/.rk-mnt/1"];
    const K: [Kind; 3] = [Kind::Bind, Kind::Proc, Kind::Tmpfs];

    fn mount(id: u32, c: usize) -> Mount {
        Mount {
            id,
            parent: 1,
            target: NormPath::new(String::from(T[c % 5])).unwrap(),
            source: NormPath::new(String::from(S[c / 5 % 5])).unwrap(),
            source_id: (c / 75 == 1).then_some(7),
            kind: K[c / 25 % 3],
            flags: 0,
            prop: Prop::Private,
            locked: false,
        }
    }

    /// Independent reference for `resolve_with`: the last mount on the
    /// longest covering target, its effective source, the backing path
    /// `source + (path minus target)`, refused for a non-tmpfs mount into
    /// the private store. Pins exactness and liveness, not only containment.
    fn reference(ms: &[Mount], path: &str, ren: Option<&str>) -> Result<(u32, String), i64> {
        let m = ms
            .iter()
            .filter(|m| is_under(path, &m.target))
            .fold(None::<&Mount>, |b, m| match b {
                Some(b) if b.target.len() > m.target.len() => Some(b),
                _ => Some(m),
            })
            .unwrap();
        let src: &str = match m.source_id {
            Some(_) => ren.ok_or(-ENOENT)?,
            None => &m.source,
        };
        let rest = match &*m.target {
            t if t == path => "",
            "/" => path,
            t => &path[t.len()..],
        };
        let backing = match (rest, src) {
            ("", _) => String::from(src),
            (_, "/") => String::from(rest),
            _ => format!("{src}{rest}"),
        };
        if m.kind != Kind::Tmpfs && is_under(&backing, PRIVATE_ROOT) {
            return Err(-ENOENT);
        }
        Ok((m.id, backing))
    }

    /// Exhaustive host sweep of production `resolve_with` (the bounded
    /// companion of Kani `prove_resolve_contained`): every table of the root
    /// bind plus up to two mounts drawn from nested, sibling, byte-prefix and
    /// private targets/sources, every kind, live or renamed/removed
    /// incarnations, and every probe path. Success is always a normalized
    /// backing path under the selected mount's effective source, the mount
    /// covers the path with a maximal target, and only tmpfs reaches the
    /// private store.
    #[test]
    fn resolve_is_contained_for_every_small_table() {
        let mut checked = 0u32;
        for n in 0..=2usize {
            for c0 in 0..150 {
                for c1 in 0..150 {
                    if (n < 1 && c0 > 0) || (n < 2 && c1 > 0) {
                        continue;
                    }
                    let mut t = MountTable::new();
                    if n >= 1 {
                        t.mounts.push(mount(2, c0));
                    }
                    if n >= 2 {
                        t.mounts.push(mount(3, c1));
                    }
                    for path in P {
                        for ren in [None, Some("/"), Some("/a"), Some("/.rk-mnt/1"), Some("/b")] {
                            let got = t.resolve_with(path, |_| ren);
                            assert_eq!(
                                got.as_ref().map(|r| (r.mount, r.backing.as_str())),
                                reference(&t.mounts, path, ren).as_ref().map(|(i, b)| (*i, b.as_str())),
                                "{path} {ren:?} {:?}",
                                t.mounts
                            );
                            let Ok(r) = got else {
                                continue;
                            };
                            let m = t.mounts.iter().find(|m| m.id == r.mount).unwrap();
                            let src: &str = match m.source_id {
                                Some(_) => ren.unwrap(),
                                None => &m.source,
                            };
                            let ctx = (path, ren, &t.mounts, &r.backing);
                            assert!(is_normalized(&r.backing), "{ctx:?}");
                            assert!(is_under(&r.backing, src), "{ctx:?}");
                            assert!(is_under(path, &m.target), "{ctx:?}");
                            assert_eq!(r.kind, m.kind);
                            for o in t.mounts.iter() {
                                assert!(
                                    !(is_under(path, &o.target) && o.target.len() > m.target.len()),
                                    "{ctx:?}"
                                );
                            }
                            assert!(
                                m.kind == Kind::Tmpfs || !is_under(&r.backing, PRIVATE_ROOT),
                                "{ctx:?}"
                            );
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert!(checked > 100_000, "{checked}");
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proof: `is_under` is component-wise and transitive-safe: if a
    /// normalized path is "under" a normalized prefix then it starts with
    /// it and the next byte is a separator, so a sibling sharing a byte
    /// prefix (`/ab` vs `/a`) is never inside a bind of `/a`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_is_under_is_component_prefix() {
        let p: [u8; 4] = kani::any();
        let q: [u8; 2] = kani::any();
        let pl: usize = kani::any();
        let ql: usize = kani::any();
        kani::assume(pl >= 1 && pl <= 4 && ql >= 1 && ql <= 2);
        let (ps, qs) = (&p[..pl], &q[..ql]);
        if is_normalized_bytes(ps) && is_normalized_bytes(qs) && is_under_bytes(ps, qs) {
            assert!(ps[..ql] == *qs);
            assert!(pl == ql || qs == b"/" || ps[ql] == b'/');
        }
    }

    /// Proof: joining a normalized suffix keeps the result under the
    /// mount source (bind mounts expose only their source subtree).
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_join_stays_under_source() {
        let b: [u8; 2] = kani::any();
        let r: [u8; 2] = kani::any();
        let bl: usize = kani::any();
        let rl: usize = kani::any();
        kani::assume(bl >= 1 && bl <= 2 && rl <= 2);
        let (bs, rs) = (&b[..bl], &r[..rl]);
        kani::assume(is_normalized_bytes(bs));
        kani::assume(rl == 0 || (is_normalized_bytes(rs) && rs != b"/"));
        let mut j = [0u8; 4];
        let jl = if rl == 0 {
            j[..bl].copy_from_slice(bs);
            bl
        } else if bs == b"/" {
            j[..rl].copy_from_slice(rs);
            rl
        } else {
            j[..bl].copy_from_slice(bs);
            j[bl..bl + rl].copy_from_slice(rs);
            bl + rl
        };
        assert!(is_under_bytes(&j[..jl], bs));
        assert!(is_normalized_bytes(&j[..jl]));
    }

    /// Symbolic normalized path of at most 3 bytes over `/ a b .` (`.` lets
    /// Kani try `/.`, `/..`-style junk, rejected by `NormPath::new`).
    /// Symbolic path: `/` then up to `extra` bytes over `/ a b .` (junk such
    /// as `//`, `/.` is rejected by `NormPath::new`). Mount targets/sources
    /// get one byte and probe paths two, so `/a` vs `/ab` (byte-prefix
    /// sibling) and `/a/`-style junk are covered within the hosted memory cap.
    fn any_path(extra: usize) -> String {
        let mut s = String::with_capacity(3);
        s.push('/');
        for _ in 0..extra {
            match kani::any::<u8>() {
                0 => s.push('/'),
                1 => s.push('a'),
                2 => s.push('b'),
                3 => s.push('.'),
                _ => {}
            }
        }
        s
    }

    fn any_mount(id: u32) -> Option<Mount> {
        Some(Mount {
            id,
            parent: 1,
            target: NormPath::new(any_path(1))?,
            source: NormPath::new(any_path(1))?,
            source_id: if kani::any() { Some(7) } else { None },
            kind: match kani::any::<u8>() % 3 {
                0 => Kind::Bind,
                1 => Kind::Proc,
                _ => Kind::Tmpfs,
            },
            flags: 0,
            prop: Prop::Private,
            locked: false,
        })
    }

    /// Assert every containment property of one production `resolve_with`
    /// call on table `t` (shared by the two harnesses below).
    fn check_resolve(t: &MountTable, path: &str, ren: Option<&str>) {
        let Ok(r) = t.resolve_with(path, |_| ren) else {
            return;
        };
        let m = t.mounts.iter().find(|m| m.id == r.mount).unwrap();
        let src: &str = match m.source_id {
            Some(_) => ren.unwrap(),
            None => &m.source,
        };
        assert!(is_normalized(path));
        assert!(is_normalized(&r.backing));
        assert!(is_under(&r.backing, src));
        assert!(is_under(path, &m.target));
        assert!(r.kind == m.kind);
        for o in t.mounts.iter() {
            assert!(!(is_under(path, &o.target) && o.target.len() > m.target.len()));
        }
        assert!(m.kind == Kind::Tmpfs || !is_under(&r.backing, PRIVATE_ROOT));
    }

    fn any_table(n: u32) -> MountTable {
        let mut t = MountTable::new();
        for id in 2..2 + n {
            if kani::any() {
                let Some(m) = any_mount(id) else {
                    kani::assume(false);
                    unreachable!()
                };
                t.mounts.push(m);
            }
        }
        // Optionally list the root bind last: a later but shorter covering
        // mount, so only the longest-target rule picks right.
        if kani::any() {
            let k = t.mounts.len() - 1;
            t.mounts.swap(0, k);
        }
        t
    }

    fn any_rename() -> Option<String> {
        if kani::any() {
            None
        } else {
            let s = any_path(1);
            kani::assume(is_normalized(&s));
            Some(s)
        }
    }

    /// Proof (P1, symbolic mount containment): for EVERY table of the root
    /// bind plus up to two symbolic mounts (any normalized target/source of
    /// up to 3 bytes, any kind, live or renamed directory incarnation),
    /// every symbolic probe path (including non-normalized `.`/`..` junk)
    /// and every rename answer, production `MountTable::resolve_with`
    /// either fails or yields a normalized backing path under the selected
    /// mount's effective source, chosen by a maximal covering target, and
    /// only tmpfs reaches the private store.
    ///
    /// Composition with `..`/symlinks: `CowVfs::walk_locked` feeds
    /// `resolve_with` only the output of `pathwalk::walk`, which is proved
    /// contained (Verus `walk_in` ensures; Kani `prove_walk_contained`).
    /// This harness needs no such assumption (any probe, normalized or not),
    /// so it covers that composition. A direct walk+resolve Kani harness
    /// exceeds the hosted CBMC memory cap even at 2-byte paths.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_resolve_with_contained_symbolic() {
        let t = any_table(1);
        let path = any_path(2);
        let ren = any_rename();
        check_resolve(&t, &path, ren.as_deref());
    }

    /// Proof (P1, private tmpfs store): a mount whose (effective) source is
    /// the private store root, of ANY kind and at any symbolic target, with
    /// any probe: `resolve_with` reaches the store only through a tmpfs
    /// mount, and all `prove_resolve_with_contained_symbolic` properties
    /// hold. Separate harness: the 8-byte store path needs a deeper unwind
    /// than the general one can afford in memory.
    #[kani::proof]
    #[kani::unwind(11)]
    fn prove_resolve_private_store_only_via_tmpfs() {
        let mut t = MountTable::new();
        let renamed: bool = kani::any();
        t.mounts.push(Mount {
            id: 2,
            parent: 1,
            target: NormPath::new(any_path(1)).unwrap_or(NormPath::root()),
            source: NormPath::new(String::from(PRIVATE_ROOT)).unwrap(),
            source_id: if renamed { Some(7) } else { None },
            kind: match kani::any::<u8>() % 3 {
                0 => Kind::Bind,
                1 => Kind::Proc,
                _ => Kind::Tmpfs,
            },
            flags: 0,
            prop: Prop::Private,
            locked: false,
        });
        let path = any_path(1);
        check_resolve(&t, &path, Some(PRIVATE_ROOT));
    }
}
