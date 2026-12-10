//! errno selection for the namespace-changing VFS calls (`rename`,
//! `link`, `unlink`, `rmdir`) as pure decision functions over the facts
//! the VFS looked up. Verus (`crates/kernel/verus/vfs_errno.rs`) proves,
//! for all inputs, that each production decision equals its Linux spec:
//! the order in which Linux 6.x (`fs/namei.c`) reports errors:
//!
//! - `rename` (`do_renameat2` -> `vfs_rename`): parent walk of old, then
//!   of new (ENOENT/ENOTDIR); `/` as either name (last component not
//!   LAST_NORM: EBUSY); source missing (ENOENT); RENAME_NOREPLACE onto an
//!   existing name (EEXIST); same dentry (success, nothing done); source
//!   an ancestor of the target (`trap`: EINVAL); target an ancestor of the
//!   source (`trap`: ENOTEMPTY); two names of one inode (success, nothing
//!   done); `may_delete` of the target: dir over non-dir ENOTDIR, non-dir
//!   over dir EISDIR; non-empty target dir (ENOTEMPTY).
//! - `link` (`do_linkat` -> `vfs_link`): walk of old (ENOENT/ENOTDIR),
//!   old missing (ENOENT), parent walk of new, new exists
//!   (`filename_create`: EEXIST), old is a directory (EPERM).
//! - `unlink` (`do_unlinkat`): parent walk, missing (ENOENT), directory
//!   (EISDIR; `/` is a directory).
//! - `rmdir` (`do_rmdir`): parent walk, `/` (EBUSY), missing (ENOENT),
//!   not a directory (ENOTDIR), not empty (ENOTEMPTY).
//!
//! Quota (ENOSPC) is checked by the caller after a successful decision,
//! as Linux reports ENOSPC only once the operation would allocate.
//! Trusted: that the VFS computes the facts correctly (one `lookup_entry`
//! per fact; the lookup itself is `overlay_step`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Result of walking a path's ancestors (Linux `link_path_walk`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anc {
    Ok,
    /// An ancestor does not exist: ENOENT.
    Missing,
    /// An ancestor is not a directory: ENOTDIR.
    NotDir,
}

/// What a name resolves to.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Absent,
    Dir,
    NonDir,
}

/// The errno a decision selects (mapped to `VfsError` by the VFS).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    NoEnt,
    NotDir,
    Busy,
    Exist,
    Inval,
    IsDir,
    NotEmpty,
    Perm,
}

/// What a successful rename does.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenameAct {
    /// Linux returns 0 without changing anything.
    Noop,
    /// Move the source (and its subtree) over the target.
    Move,
}

/// Facts `rename(old, new)` decides on.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug)]
pub struct RenameFacts {
    pub old_anc: Anc,
    pub new_anc: Anc,
    /// `old` or `new` is `/`.
    pub root: bool,
    pub src: Kind,
    pub dst: Kind,
    pub noreplace: bool,
    pub same_path: bool,
    /// `new` is strictly below `old`.
    pub new_under_old: bool,
    /// `old` is strictly below `new`.
    pub old_under_new: bool,
    /// `old` and `new` are two names of one inode.
    pub same_ino: bool,
    /// `new` is a directory with visible children.
    pub dst_nonempty: bool,
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn anc_spec(a: Anc) -> Option<Fail> {
    match a {
        Anc::Ok => None,
        Anc::Missing => Some(Fail::NoEnt),
        Anc::NotDir => Some(Fail::NotDir),
    }
}

/// Linux `do_renameat2` / `vfs_rename` error order.
pub open spec fn rename_spec(f: RenameFacts) -> Result<RenameAct, Fail> {
    if anc_spec(f.old_anc).is_some() { Err(anc_spec(f.old_anc).unwrap()) }
    else if anc_spec(f.new_anc).is_some() { Err(anc_spec(f.new_anc).unwrap()) }
    else if f.root { Err(Fail::Busy) }
    else if f.src == Kind::Absent { Err(Fail::NoEnt) }
    else if f.noreplace && f.dst != Kind::Absent { Err(Fail::Exist) }
    else if f.same_path { Ok(RenameAct::Noop) }
    else if f.new_under_old { Err(Fail::Inval) }
    else if f.old_under_new { Err(Fail::NotEmpty) }
    else if f.same_ino && f.dst != Kind::Absent { Ok(RenameAct::Noop) }
    else if f.src == Kind::Dir && f.dst == Kind::NonDir { Err(Fail::NotDir) }
    else if f.src == Kind::NonDir && f.dst == Kind::Dir { Err(Fail::IsDir) }
    else if f.dst == Kind::Dir && f.dst_nonempty { Err(Fail::NotEmpty) }
    else { Ok(RenameAct::Move) }
}

/// Linux `do_linkat` / `vfs_link` error order.
pub open spec fn link_spec(old_anc: Anc, src: Kind, new_anc: Anc, dst: Kind) -> Result<(), Fail> {
    if anc_spec(old_anc).is_some() { Err(anc_spec(old_anc).unwrap()) }
    else if src == Kind::Absent { Err(Fail::NoEnt) }
    else if anc_spec(new_anc).is_some() { Err(anc_spec(new_anc).unwrap()) }
    else if dst != Kind::Absent { Err(Fail::Exist) }
    else if src == Kind::Dir { Err(Fail::Perm) }
    else { Ok(()) }
}

/// Linux `do_unlinkat` error order.
pub open spec fn unlink_spec(anc: Anc, k: Kind) -> Result<(), Fail> {
    if anc_spec(anc).is_some() { Err(anc_spec(anc).unwrap()) }
    else if k == Kind::Absent { Err(Fail::NoEnt) }
    else if k == Kind::Dir { Err(Fail::IsDir) }
    else { Ok(()) }
}

/// Linux `do_rmdir` error order.
pub open spec fn rmdir_spec(anc: Anc, root: bool, k: Kind, nonempty: bool) -> Result<(), Fail> {
    if anc_spec(anc).is_some() { Err(anc_spec(anc).unwrap()) }
    else if root { Err(Fail::Busy) }
    else if k == Kind::Absent { Err(Fail::NoEnt) }
    else if k == Kind::NonDir { Err(Fail::NotDir) }
    else if nonempty { Err(Fail::NotEmpty) }
    else { Ok(()) }
}

} // verus!

/// Errno of an ancestor walk.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == anc_spec(a),
))]
pub const fn anc_fail(a: Anc) -> Option<Fail> {
    match a {
        Anc::Ok => None,
        Anc::Missing => Some(Fail::NoEnt), // exec
        Anc::NotDir => Some(Fail::NotDir), // exec
    }
}

/// `rename(2)` decision.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == rename_spec(f),
))]
pub fn rename_decide(f: RenameFacts) -> Result<RenameAct, Fail> {
    if let Some(e) = anc_fail(f.old_anc) {
        return Err(e);
    }
    if let Some(e) = anc_fail(f.new_anc) {
        return Err(e);
    }
    if f.root {
        return Err(Fail::Busy); // rename root
    }
    if matches!(f.src, Kind::Absent) {
        return Err(Fail::NoEnt); // rename src
    }
    if f.noreplace && !matches!(f.dst, Kind::Absent) {
        return Err(Fail::Exist); // rename noreplace
    }
    if f.same_path {
        return Ok(RenameAct::Noop); // rename same path
    }
    if f.new_under_old {
        return Err(Fail::Inval); // rename into own subtree
    }
    if f.old_under_new {
        return Err(Fail::NotEmpty); // rename onto own ancestor
    }
    if f.same_ino && !matches!(f.dst, Kind::Absent) {
        return Ok(RenameAct::Noop); // rename same inode
    }
    match (f.src, f.dst) {
        (Kind::Dir, Kind::NonDir) => Err(Fail::NotDir), // rename dir over file
        (Kind::NonDir, Kind::Dir) => Err(Fail::IsDir),  // rename file over dir
        (_, Kind::Dir) if f.dst_nonempty => Err(Fail::NotEmpty), // rename over nonempty
        _ => Ok(RenameAct::Move),
    }
}

/// `link(2)` decision.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == link_spec(old_anc, src, new_anc, dst),
))]
pub fn link_decide(old_anc: Anc, src: Kind, new_anc: Anc, dst: Kind) -> Result<(), Fail> {
    if let Some(e) = anc_fail(old_anc) {
        return Err(e);
    }
    if matches!(src, Kind::Absent) {
        return Err(Fail::NoEnt); // link src
    }
    if let Some(e) = anc_fail(new_anc) {
        return Err(e);
    }
    if !matches!(dst, Kind::Absent) {
        return Err(Fail::Exist); // link dst
    }
    if matches!(src, Kind::Dir) {
        return Err(Fail::Perm); // link dir
    }
    Ok(())
}

/// `unlink(2)` decision.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == unlink_spec(anc, k),
))]
pub fn unlink_decide(anc: Anc, k: Kind) -> Result<(), Fail> {
    if let Some(e) = anc_fail(anc) {
        return Err(e);
    }
    match k {
        Kind::Absent => Err(Fail::NoEnt), // unlink missing
        Kind::Dir => Err(Fail::IsDir),    // unlink dir
        Kind::NonDir => Ok(()),
    }
}

/// `rmdir(2)` decision.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == rmdir_spec(anc, root, k, nonempty),
))]
pub fn rmdir_decide(anc: Anc, root: bool, k: Kind, nonempty: bool) -> Result<(), Fail> {
    if let Some(e) = anc_fail(anc) {
        return Err(e);
    }
    if root {
        return Err(Fail::Busy); // rmdir root
    }
    match k {
        Kind::Absent => Err(Fail::NoEnt),             // rmdir missing
        Kind::NonDir => Err(Fail::NotDir),            // rmdir file
        Kind::Dir if nonempty => Err(Fail::NotEmpty), // rmdir nonempty
        Kind::Dir => Ok(()),
    }
}
