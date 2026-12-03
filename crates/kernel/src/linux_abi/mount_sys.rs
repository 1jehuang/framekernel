//! P1.2: `mount`, `umount2`, `pivot_root` over the per-namespace
//! [`crate::mounts::MountTable`] held by the process's `CowVfs` handle.
//!
//! Policy: a tenant may only change mounts in a mount namespace it created
//! with `unshare(CLONE_NEWNS)` (the initial namespace is the tenant root
//! and is immutable to it: EPERM, as for an unprivileged Linux caller).
//! All backing paths live in the tenant's own `CowVfs`, so no mount can
//! name another tenant's or the host's files.

use super::*;
use crate::mounts::{self, MountTable};

pub(super) const SYS_MOUNT: u64 = 165;
pub(super) const SYS_UMOUNT2: u64 = 166;
pub(super) const SYS_PIVOT_ROOT: u64 = 155;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const ENOTDIR: i64 = 20;
const EINVAL: i64 = 22;
const ENODEV: i64 = 19;

/// Flags accepted and ignored (atime policy, `MS_SILENT`).
const MS_IGNORED: u64 = mounts::MS_SILENT
    | mounts::MS_NOATIME
    | mounts::MS_NODIRATIME
    | mounts::MS_RELATIME
    | mounts::MS_STRICTATIME
    | mounts::MS_LAZYTIME;
/// Legacy magic: Linux drops it only if the top 16 bits are exactly this.
const MS_MGC_VAL: u64 = 0xC0ED_0000;
const MS_MGC_MSK: u64 = 0xFFFF_0000;

impl ProcessContext {
    fn ns_norm(&self, raw: &str) -> Result<String, i64> {
        CowVfs::normalize_path(&self.cwd, raw).map_err(|e| e.to_errno())
    }

    fn path_exists(&self, norm: &str) -> bool {
        self.vfs.is_dir("/", norm) || self.vfs.read_file("/", norm).is_ok()
    }

    fn opt_cstr(&self, ptr: u64) -> Result<Option<String>, i64> {
        if ptr == 0 {
            Ok(None)
        } else {
            self.read_user_cstr(ptr).map(Some)
        }
    }

    pub(super) fn sys_mount(&mut self, src: u64, target: u64, fstype: u64, flags: u64) -> i64 {
        match self.do_mount(src, target, fstype, flags) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    fn do_mount(&mut self, src: u64, target: u64, fstype: u64, flags: u64) -> Result<(), i64> {
        let target = self.read_user_cstr(target)?;
        let src = self.opt_cstr(src)?;
        let fstype = self.opt_cstr(fstype)?;
        if !self.vfs.has_mount_ns() {
            return Err(-EPERM);
        }
        let flags = flags & 0xFFFF_FFFF;
        let flags = if flags & MS_MGC_MSK == MS_MGC_VAL {
            flags & !MS_MGC_MSK
        } else {
            flags
        };
        let flags = flags & !MS_IGNORED;
        let tnorm = self.ns_norm(&target)?;
        if !self.path_exists(&tnorm) {
            return Err(-ENOENT);
        }
        self.flush_wbuf();
        let prop =
            mounts::MS_SHARED | mounts::MS_PRIVATE | mounts::MS_SLAVE | mounts::MS_UNBINDABLE;
        if flags & mounts::MS_REMOUNT != 0 {
            return self.vfs.with_mounts(|t| t.remount(&tnorm, flags));
        }
        if flags & prop != 0 {
            // Exactly one propagation type, optionally MS_REC.
            if (flags & prop).count_ones() != 1 || flags & !(prop | mounts::MS_REC) != 0 {
                return Err(-EINVAL);
            }
            return self.vfs.with_mounts(|t| t.set_propagation(&tnorm, flags));
        }
        if flags & mounts::MS_BIND != 0 {
            let s = src.ok_or(-EINVAL)?;
            let snorm = self.ns_norm(&s)?;
            if !self.path_exists(&snorm) {
                return Err(-ENOENT);
            }
            if self.vfs.is_dir("/", &snorm) != self.vfs.is_dir("/", &tnorm) {
                return Err(-ENOTDIR);
            }
            let rec = flags & mounts::MS_REC != 0;
            self.vfs.with_mounts(|t| t.bind(&snorm, &tnorm, rec))?;
            // Linux ignores per-mount flags on a plain bind; bwrap remounts.
            return Ok(());
        }
        if flags & mounts::MS_MOVE != 0 {
            let s = src.ok_or(-EINVAL)?;
            let snorm = self.ns_norm(&s)?;
            return self.vfs.with_mounts(|t| t.move_mount(&snorm, &tnorm));
        }
        if !self.vfs.is_dir("/", &tnorm) {
            return Err(-ENOTDIR);
        }
        let fs = fstype.ok_or(-EINVAL)?;
        match fs.as_str() {
            "proc" | "tmpfs" => {}
            "" => return Err(-EINVAL),
            _ => return Err(-ENODEV),
        }
        let backing = self.vfs.with_mounts(|t| t.mount_fs(&fs, &tnorm, flags))?;
        if fs == "tmpfs" {
            self.vfs.mkdir_backing(&backing).map_err(|e| e.to_errno())?;
        }
        Ok(())
    }

    pub(super) fn sys_umount2(&mut self, target: u64, flags: u64) -> i64 {
        let r = (|| {
            let t = self.read_user_cstr(target)?;
            if !self.vfs.has_mount_ns() {
                return Err(-EPERM);
            }
            let n = self.ns_norm(&t)?;
            self.flush_wbuf();
            self.vfs.with_mounts(|tb| tb.umount(&n, flags))
        })();
        r.map(|()| 0).unwrap_or_else(|e| e)
    }

    pub(super) fn sys_pivot_root(&mut self, new_root: u64, put_old: u64) -> i64 {
        let r = (|| {
            let nr = self.read_user_cstr(new_root)?;
            let po = self.read_user_cstr(put_old)?;
            if !self.vfs.has_mount_ns() {
                return Err(-EPERM);
            }
            let nn = self.ns_norm(&nr)?;
            let pn = self.ns_norm(&po)?;
            for p in [&nn, &pn] {
                if !self.path_exists(p) {
                    return Err(-ENOENT);
                }
                if !self.vfs.is_dir("/", p) {
                    return Err(-ENOTDIR);
                }
            }
            self.flush_wbuf();
            self.vfs.with_mounts(|t| t.pivot_root(&nn, &pn))?;
            // Linux moves a cwd at the old root to the new root; a cwd inside
            // the new root keeps pointing at the same directory.
            self.cwd = if mounts::is_under(&self.cwd, &nn) {
                let rest = &self.cwd[if nn == "/" { 0 } else { nn.len() }..];
                if rest.is_empty() {
                    String::from("/")
                } else {
                    String::from(rest)
                }
            } else {
                String::from("/")
            };
            Ok(())
        })();
        r.map(|()| 0).unwrap_or_else(|e| e)
    }
}

/// Unused helper kept for symmetry with tests that build tables directly.
#[allow(dead_code)]
fn fresh() -> MountTable {
    MountTable::new()
}
