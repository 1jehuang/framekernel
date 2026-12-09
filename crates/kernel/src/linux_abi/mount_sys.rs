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
use alloc::string::ToString;

pub(super) const SYS_MOUNT: u64 = 165;
pub(super) const SYS_UMOUNT2: u64 = 166;
pub(super) const SYS_PIVOT_ROOT: u64 = 155;
pub(super) const SYS_OPENAT2: u64 = 437;
pub(super) const SYS_MOUNT_SETATTR: u64 = 442;

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const E2BIG: i64 = 7;
const ENOTDIR: i64 = 20;
const EINVAL: i64 = 22;
const ENODEV: i64 = 19;

/// `openat2` resolve flags (linux/openat2.h).
const BWRAP_RESOLVE: u64 = 0x10 | 0x02; // IN_ROOT | NO_MAGICLINKS
const RESOLVE_CACHED: u64 = 0x20;

/// Until constraints are enforced during the same walk that opens the file,
/// do not advertise support for them. Unknown/unsupported bits are EINVAL.
fn admit_open_resolution(resolve: u64) -> Result<(), i64> {
    match resolve {
        0 | BWRAP_RESOLVE => Ok(()),
        RESOLVE_CACHED => Err(-11), // EAGAIN: cannot guarantee a cache-only walk
        _ => Err(-EINVAL),
    }
}
/// Unlike legacy open(2), openat2 rejects extra flags on a path-only open.
/// In particular, never pass O_PATH|O_TRUNC to the ordinary VFS open path.
fn check_open_how(flags: u64, mode: u64) -> Result<(), i64> {
    const PATH_FLAGS: u64 = O_PATH | O_DIRECTORY_FLAG | O_NOFOLLOW | O_CLOEXEC;
    if flags >> 32 != 0
        || flags & O_PATH != 0 && flags & !PATH_FLAGS != 0
        || mode & !0o7777 != 0
        || mode != 0 && flags & (O_CREAT | O_TMPFILE_BIT) == 0
    {
        return Err(-EINVAL);
    }
    Ok(())
}

/// Smallest `struct open_how` (OPEN_HOW_SIZE_VER0).
const OPEN_HOW_VER0: usize = 24;

/// `mount_setattr` attribute bits (linux/mount.h) and their `MS_*` twins.
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_NOEXEC: u64 = 0x8;
const MOUNT_ATTR_SUPPORTED: u64 = 0xF;
const MOUNT_ATTR_SIZE_VER0: usize = 32;
const AT_EMPTY_PATH: u64 = 0x1000;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_NO_AUTOMOUNT: u64 = 0x800;
const AT_RECURSIVE: u64 = 0x8000;

/// Import the known prefix once and inspect unknown extension bytes without
/// allocating or keeping a page-sized object on the syscall stack.
fn versioned_args<const N: usize>(
    ptr: u64,
    size: u64,
    mut copy: impl FnMut(u64, &mut [u8]) -> Result<(), i64>,
) -> Result<[u8; N], i64> {
    if size < N as u64 {
        return Err(-EINVAL);
    }
    if size > 4096 {
        return Err(-E2BIG);
    }
    let mut head = [0; N];
    let mut chunk = [0; 128];
    copy(ptr, &mut head)?;
    let mut offset = N as u64;
    let mut unknown = false;
    while offset < size {
        let n = (size - offset).min(chunk.len() as u64) as usize;
        copy(ptr.checked_add(offset).ok_or(-EFAULT)?, &mut chunk[..n])?;
        unknown |= chunk[..n].iter().any(|&b| b != 0);
        offset += n as u64;
    }
    if unknown { Err(-E2BIG) } else { Ok(head) }
}

/// `/proc/self/fd/N` or `/proc/<own namespace pid>/fd/N` → `N` (Linux
/// magic links); access through the Verus gate `proc_target::may_open`.
fn proc_fd_num(p: &str, vpid: i64) -> Option<usize> {
    let n = crate::proc_target::own_entry(p, vpid)?.strip_prefix("fd/")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// `MS_*` per-mount flags for `MOUNT_ATTR_*` bits.
fn attr_to_ms(a: u64) -> u64 {
    let mut f = 0;
    for (attr, ms) in [
        (MOUNT_ATTR_RDONLY, mounts::MS_RDONLY),
        (MOUNT_ATTR_NOSUID, mounts::MS_NOSUID),
        (MOUNT_ATTR_NODEV, mounts::MS_NODEV),
        (MOUNT_ATTR_NOEXEC, mounts::MS_NOEXEC),
    ] {
        if a & attr != 0 {
            f |= ms;
        }
    }
    f
}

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

type PinnedLookup = (
    String,
    u32,
    Option<(String, Arc<crate::vfs::OpenToken>)>,
    Option<crate::vfs::DirectoryPin>,
    Option<(u64, crate::vfs::LinkTarget)>,
);

impl ProcessContext {
    /// Path an fd refers to through a `/proc/self/fd/N` magic link.
    pub(super) fn proc_fd_target(&self, p: &str) -> Option<String> {
        let n = proc_fd_num(p, self.vpid)?;
        match self.fds.get(n).and_then(Option::as_ref) {
            Some(FdEntry::File { path, .. }) => Some(path.clone()),
            _ => None,
        }
    }

    fn ns_norm(&self, raw: &str) -> Result<String, i64> {
        if proc_fd_num(raw, self.vpid).is_some() {
            return Err(-ENOENT);
        }
        CowVfs::normalize_path(&self.cwd, raw).map_err(|e| e.to_errno())
    }

    fn bind_operand(&self, raw: &str) -> Result<Option<&crate::vfs::DirectoryPin>, i64> {
        let Some(n) = proc_fd_num(raw, self.vpid) else {
            return Ok(None);
        };
        if raw.rsplit('/').next() != Some(n.to_string().as_str()) {
            return Err(-ENOENT);
        }
        match self.fd_entry(n) {
            Some(FdEntry::Path(d)) => match &d.object {
                PathObject::Directory(pin) => Ok(Some(pin)),
                _ => Err(-ENOTDIR),
            },
            _ => Err(-ENOENT),
        }
    }

    fn bind_paths(&self, src: &str, dst: &str, rec: bool) -> Result<(), i64> {
        self.vfs.bind_paths(
            &self.cwd,
            (src, self.bind_operand(src)?),
            (dst, self.bind_operand(dst)?),
            rec,
        )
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

    /// Unconstrained openat2 uses the same component walk as openat.
    pub(super) fn sys_openat2(&mut self, dirfd: u64, path: u64, how: u64, size: u64) -> i64 {
        let buf = match versioned_args::<OPEN_HOW_VER0>(how, size, |p, b| self.copy_in(p, b)) {
            Ok(buf) => buf,
            Err(e) => return e,
        };
        let w = |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
        let (flags, mode, resolve) = (w(0), w(1), w(2));
        if let Err(e) = check_open_how(flags, mode) {
            return e;
        }
        if let Err(e) = admit_open_resolution(resolve) {
            return e;
        }
        let raw = match self.read_user_cstr(path) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let result = if resolve == BWRAP_RESOLVE && flags & O_PATH != 0 {
            self.open_rooted_path_fd(dirfd as i64, &raw, flags)
        } else if resolve == BWRAP_RESOLVE {
            self.open_rooted_regular(dirfd as i64, &raw, flags)
        } else {
            self.open_at_raw(dirfd as i64, &raw, flags, mode as u16)
        };
        result.map(|fd| fd as i64).unwrap_or_else(|e| e)
    }

    /// Consume the object captured by the walk, not its display pathname.
    pub(super) fn path_description(
        opened: PinnedLookup,
        flags: u64,
    ) -> Result<PathDescriptor, i64> {
        let (_, mode, file, dir, link) = opened;
        if flags & O_DIRECTORY_FLAG != 0 && mode & 0o170000 != 0o040000 {
            return Err(-ENOTDIR);
        }
        let object = match (dir, file, link) {
            (Some(d), _, _) => PathObject::Directory(d),
            (_, Some((key, tok)), _) => PathObject::File(key, tok),
            (_, _, Some((ino, target))) => PathObject::Symlink(ino, target),
            _ => return Err(-EINVAL),
        };
        Ok(PathDescriptor {
            object,
            mode,
            flags: flags & (O_PATH | O_DIRECTORY_FLAG | O_NOFOLLOW),
        })
    }

    pub(super) fn install_path_fd(
        &mut self,
        opened: PinnedLookup,
        flags: u64,
    ) -> Result<usize, i64> {
        let desc = Self::path_description(opened, flags)?;
        let fd = self.alloc_fd(FdEntry::Path(Arc::new(desc)))?;
        self.set_cloexec(fd, flags & O_CLOEXEC != 0);
        Ok(fd)
    }

    fn rooted_fd_lookup(&self, dirfd: i64, raw: &str, follow: bool) -> Result<PinnedLookup, i64> {
        if raw.is_empty() {
            return Err(-ENOENT);
        }
        if let Some(FdEntry::Path(desc)) = self.fd_entry(dirfd as i32 as usize) {
            let PathObject::Directory(pin) = &desc.object else {
                return Err(-ENOTDIR);
            };
            return self
                .vfs
                .open_from_directory(pin, raw, follow)
                .map_err(|e| e.to_errno());
        }
        // Legacy readable directory descriptors do not yet carry a pin.
        let root = self.rename_base(dirfd, ".")?;
        if root != "/" {
            return Err(-EINVAL);
        }
        self.vfs
            .open_rooted_pinned(root, raw, follow)
            .map_err(|e| e.to_errno())
    }

    fn open_rooted_path_fd(&mut self, dirfd: i64, raw: &str, flags: u64) -> Result<usize, i64> {
        let opened = self.rooted_fd_lookup(dirfd, raw, flags & O_NOFOLLOW == 0)?;
        self.install_path_fd(opened, flags)
    }

    fn open_rooted_regular(&mut self, dirfd: i64, raw: &str, flags: u64) -> Result<usize, i64> {
        if flags & !(O_CLOEXEC | O_NOFOLLOW) != 0 {
            return Err(-EINVAL);
        }
        let (_, mode, handle, _, _) = self.rooted_fd_lookup(dirfd, raw, flags & O_NOFOLLOW == 0)?;
        if mode & 0o170000 == 0o120000 {
            return Err(-40); // ELOOP for a final symlink opened O_NOFOLLOW
        }
        let (path, token) = handle.ok_or(-EINVAL)?;
        let offset = FileOff::new(0);
        offset.hold(token);
        offset.set_acc(flags);
        let fd = self.alloc_fd(FdEntry::File {
            path,
            offset,
            writable: false,
        })?;
        self.set_cloexec(fd, flags & O_CLOEXEC != 0);
        Ok(fd)
    }

    /// `mount_setattr(dirfd, path, flags, attr, size)`: change per-mount
    /// ro/nosuid/nodev/noexec (and propagation) of the mount at `path`.
    pub(super) fn sys_mount_setattr(
        &mut self,
        dirfd: u64,
        path: u64,
        flags: u64,
        attr: u64,
        size: u64,
    ) -> i64 {
        let r = (|| {
            if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_RECURSIVE) != 0
            {
                return Err(-EINVAL);
            }
            let buf =
                versioned_args::<MOUNT_ATTR_SIZE_VER0>(attr, size, |p, b| self.copy_in(p, b))?;
            let w =
                |i: usize| u64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]));
            let (set, clr, prop, userns) = (w(0), w(1), w(2), w(3));
            if (set | clr) & !MOUNT_ATTR_SUPPORTED != 0 || userns != 0 {
                return Err(-EINVAL);
            }
            let raw = self.read_user_cstr(path)?;
            self.apply_mount_attrs(dirfd as i64, raw, flags, set, clr, prop)
        })();
        r.map(|()| 0).unwrap_or_else(|e| e)
    }

    fn apply_mount_attrs(
        &mut self,
        dirfd: i64,
        raw: String,
        flags: u64,
        set: u64,
        clr: u64,
        prop: u64,
    ) -> Result<(), i64> {
        let (name, pin) = if raw.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(-ENOENT);
            }
            match self.fd_entry(dirfd as i32 as usize) {
                Some(FdEntry::Path(d)) => match &d.object {
                    PathObject::Directory(pin) => (String::new(), Some(pin.clone())),
                    _ => return Err(-EINVAL),
                },
                // Legacy file descriptors have no mount-view identity. Never
                // authorize a mount mutation by reopening their display path.
                Some(_) => return Err(-EINVAL),
                None => return Err(-EBADF),
            }
        } else {
            (self.ns_norm(&self.at_path(dirfd, raw)?)?, None)
        };
        self.flush_wbuf();
        self.vfs.set_mount_attrs(
            &name,
            pin.as_ref(),
            flags & AT_RECURSIVE != 0,
            attr_to_ms(set),
            attr_to_ms(clr),
            prop,
        )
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
        let prop =
            mounts::MS_SHARED | mounts::MS_PRIVATE | mounts::MS_SLAVE | mounts::MS_UNBINDABLE;
        if flags & mounts::MS_BIND != 0 && flags & (mounts::MS_REMOUNT | prop) == 0 {
            self.flush_wbuf();
            return self.bind_paths(
                src.as_deref().ok_or(-EINVAL)?,
                &target,
                flags & mounts::MS_REC != 0,
            );
        }
        let tnorm = self.ns_norm(&target)?;
        if !self.path_exists(&tnorm) {
            return Err(-ENOENT);
        }
        self.flush_wbuf();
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
            // Linux keeps every open fd and the cwd on its dentry; a cwd at
            // the old root moves to the new root (chroot_fs_refs). Our fds
            // and cwd hold namespace paths, so move them with the same map
            // the mount table used: they keep naming the same directory, and
            // `*at(dirfd, ..)` from a pre-pivot dirfd resolves like Linux.
            // Kernel-synthesised /proc, /sys and /dev files do not depend on
            // the mount table, so those fds keep their path.
            let synthetic = |p: &str| {
                ["/proc", "/sys", "/dev"]
                    .iter()
                    .any(|t| mounts::is_under(p, t))
            };
            for e in self.fds.entries_mut() {
                if let FdEntry::File { path, .. } = e {
                    if !synthetic(path) {
                        *path = mounts::pivot_remap(path, &nn, &pn);
                    }
                }
            }
            self.cwd = if self.cwd == "/" {
                String::from("/")
            } else {
                mounts::pivot_remap(&self.cwd, &nn, &pn)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_args_check_last_byte_and_preserve_fault_precedence() {
        let mut bytes = [0u8; 4096];
        bytes[0] = 9;
        let read = |bytes: &[u8], fault: usize| {
            versioned_args::<24>(0, 4096, |p, b| {
                let start = p as usize;
                if start + b.len() > fault {
                    return Err(-EFAULT);
                }
                b.copy_from_slice(&bytes[start..start + b.len()]);
                Ok(())
            })
        };
        assert_eq!(read(&bytes, 4096).unwrap()[0], 9);
        bytes[4095] = 1;
        assert_eq!(read(&bytes, 4096), Err(-E2BIG));
        bytes[24] = 1;
        assert_eq!(read(&bytes, 4095), Err(-EFAULT));
        for (size, errno) in [(23, EINVAL), (4097, E2BIG)] {
            assert_eq!(
                versioned_args::<24>(0, size, |_, _| panic!("invalid size reached usercopy")),
                Err(-errno)
            );
        }
    }

    #[test]
    fn openat2_never_admits_unenforced_resolution_constraints() {
        for resolve in 0..=127 {
            let expected = match resolve {
                0 | BWRAP_RESOLVE => Ok(()),
                32 => Err(-11),
                _ => Err(-22),
            };
            assert_eq!(admit_open_resolution(resolve), expected);
        }
        assert_eq!(admit_open_resolution(1 << 63), Err(-22));
    }

    #[test]
    fn rooted_absolute_names_do_not_ignore_bad_dirfds() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        assert_eq!(p.open_rooted_regular(12345, "/", 0), Err(-EBADF));
        let f = p.open_path("/tmp/file", O_CREAT | 1).unwrap() as i64;
        assert_eq!(p.open_rooted_regular(f, "/", 0), Err(-ENOTDIR));
    }

    #[test]
    fn rooted_regular_fd_consumes_pinned_handle() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.write_file("/", "/tmp/source", b"original").unwrap();
        let root = p.open_path("/", O_DIRECTORY_FLAG).unwrap() as i64;
        assert_eq!(p.open_rooted_regular(999, "/tmp/source", 0), Err(-EBADF));
        assert_eq!(
            p.open_rooted_regular(AT_FDCWD, "/tmp/source", 0),
            Err(-EINVAL)
        );
        assert_eq!(
            p.open_rooted_regular(root, "tmp/source", O_TRUNC),
            Err(-EINVAL)
        );
        let fd = p
            .open_rooted_regular(root, "../../tmp/source", O_CLOEXEC)
            .unwrap();
        assert!(p.fd_cloexec[fd]);
        p.vfs.rename("/tmp", "source", "moved", false).unwrap();
        p.vfs.write_file("/", "/tmp/source", b"new file").unwrap();
        let mut bytes = [0; 8];
        assert_eq!(p.read_fd(fd, &mut bytes), Ok(8));
        assert_eq!(&bytes, b"original");
    }

    #[test]
    fn rooted_path_fd_pins_directory_and_denies_data_access() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.mkdir("/tmp", "box").unwrap();
        p.vfs.write_file("/tmp/box", "leaf", b"original").unwrap();
        let root = p.open_path("/tmp/box", O_PATH | O_DIRECTORY_FLAG).unwrap() as i64;
        p.vfs.rename("/tmp", "box", "moved", false).unwrap();
        p.vfs.mkdir("/tmp", "box").unwrap();
        p.vfs
            .write_file("/tmp/box", "leaf", b"replacement")
            .unwrap();
        let fd = p
            .open_rooted_path_fd(root, "/../leaf", O_PATH | O_CLOEXEC)
            .unwrap();
        assert!(p.fd_cloexec[fd]);
        let dup = p.sys_fcntl(fd, 0, 0) as usize;
        assert_eq!(p.sys_fcntl(dup, 3, 0), O_PATH as i64);
        assert_eq!(p.sys_fcntl(dup, 4, 0), -EBADF);
        assert_eq!(p.read_fd(dup, &mut [0]), Err(-EBADF));
        assert_eq!(p.write_fd(dup, b"x"), Err(-EBADF));
        assert_eq!(p.sys_getdents64(root as usize, 0, 0), -EBADF);
        let f = p.open_rooted_regular(root, "leaf", 0).unwrap();
        let mut buf = [0; 8];
        assert_eq!(p.read_fd(f, &mut buf), Ok(8));
        assert_eq!(&buf, b"original");
        assert_eq!(
            p.open_rooted_path_fd(root, "leaf", O_PATH | O_DIRECTORY_FLAG),
            Err(-ENOTDIR)
        );
        assert_eq!(p.open_path("/tmp/absent", O_PATH | O_CREAT), Err(-ENOENT));
        p.open_path("/tmp/moved/leaf", O_PATH | O_TRUNC | 2)
            .unwrap();
        assert_eq!(
            &*p.vfs.read_file("/tmp/moved", "leaf").unwrap(),
            b"original"
        );
    }

    #[test]
    fn open_how_rejects_mutation_flags_on_path_only_opens() {
        for flags in [O_CREAT, O_TRUNC, O_APPEND_FLAG, 1, 2, O_TMPFILE_BIT] {
            assert_eq!(check_open_how(O_PATH | flags, 0), Err(-EINVAL));
        }
        assert_eq!(
            check_open_how(O_PATH | O_DIRECTORY_FLAG | O_CLOEXEC, 0),
            Ok(())
        );
        assert_eq!(check_open_how(O_PATH | O_NOFOLLOW, 0), Ok(()));
        assert_eq!(check_open_how(O_PATH, 0o600), Err(-EINVAL));
    }

    #[test]
    fn proc_fd_magic_links_name_only_own_fds() {
        assert_eq!(proc_fd_num("/proc/self/fd/7", 42), Some(7));
        assert_eq!(proc_fd_num("/proc/42/fd/12", 42), Some(12));
        assert_eq!(proc_fd_num("/proc/43/fd/12", 42), None);
        assert_eq!(proc_fd_num("/proc/self/fd/", 42), None);
        assert_eq!(proc_fd_num("/proc/self/fd/1x", 42), None);
        assert_eq!(proc_fd_num("/proc/self/fdinfo/1", 42), None);
        assert_eq!(proc_fd_num("/proc/thread-self/fd/2", 42), Some(2));
    }

    #[test]
    fn bind_consumes_directory_pins_without_reopening_names() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        for n in ["src", "dst", "gone"] {
            p.vfs.mkdir("/tmp", n).unwrap();
        }
        let pin = |p: &mut ProcessContext, name: &str| {
            let fd = p.open_path(name, O_PATH | O_DIRECTORY_FLAG).unwrap();
            alloc::format!("/proc/self/fd/{fd}")
        };
        let src = pin(&mut p, "/tmp/src");
        let dst = pin(&mut p, "/tmp/dst");
        let gone = pin(&mut p, "/tmp/gone");
        assert_eq!(p.bind_paths(&src, &dst, false), Err(-EPERM));
        p.vfs = p.vfs.unshare_mounts(false);
        p.vfs.rmdir("/tmp", "gone").unwrap();
        p.vfs.mkdir("/tmp", "gone").unwrap();
        assert_eq!(p.bind_paths(&gone, &dst, false), Err(-ENOENT));
        assert_eq!(p.bind_paths(&src, &gone, false), Err(-ENOENT));
        for (n, m) in [("src", "source"), ("dst", "target")] {
            p.vfs.rename("/tmp", n, m, false).unwrap();
            p.vfs.mkdir("/tmp", n).unwrap();
        }
        p.vfs
            .write_file("/tmp/source", "marker", b"original")
            .unwrap();
        p.bind_paths(&src, &dst, false).unwrap();
        assert_eq!(
            &*p.vfs.read_file("/tmp/target", "marker").unwrap(),
            b"original"
        );
        assert!(p.vfs.read_file("/tmp/dst", "marker").is_err());
        assert_eq!(p.bind_paths(&src, &dst, false), Err(-ENOENT)); // covered pin
        let alias = pin(&mut p, "/tmp/target");
        p.vfs = p.vfs.unshare_mounts(false);
        assert_eq!(p.bind_paths(&alias, "/tmp/dst", false), Err(-ENOENT));
        p.vfs
            .with_mounts(|m| m.bind("/tmp", "/proc", false))
            .unwrap();
        assert_eq!(p.bind_paths(&src, "/tmp/dst", false), Err(-ENOENT));
    }

    #[test]
    fn pinned_mount_attrs_validate_identity_and_preflight_subtree() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        let pin = |p: &mut ProcessContext, name| {
            p.open_path(name, O_PATH | O_DIRECTORY_FLAG).unwrap() as i64
        };
        let apply = |p: &mut ProcessContext, fd, set, clr, prop| {
            p.apply_mount_attrs(
                fd,
                String::new(),
                AT_EMPTY_PATH | AT_RECURSIVE,
                set,
                clr,
                prop,
            )
        };
        let snapshot = |p: &mut ProcessContext| p.vfs.with_mounts(|t| t.clone());
        let root = pin(&mut p, "/");
        assert_eq!(apply(&mut p, root, 1, 0, 0), Err(-EPERM));
        p.vfs = p.vfs.unshare_mounts(false);
        for name in ["src", "src/sub", "child", "view"] {
            p.vfs.mkdir("/tmp", name).unwrap();
        }
        p.bind_paths("/tmp/src", "/tmp/view", false).unwrap();
        p.bind_paths("/tmp/child", "/tmp/view/sub", false).unwrap();
        let old = pin(&mut p, "/tmp/view");
        apply(&mut p, old, MOUNT_ATTR_NOSUID, 0, mounts::MS_PRIVATE).unwrap();
        let initial = snapshot(&mut p);
        for m in &initial.mounts()[1..] {
            assert_eq!(m.flags, mounts::MS_NOSUID);
            assert_eq!(m.prop, mounts::Prop::Private);
        }
        assert_eq!(initial.mounts()[0].flags, 0);
        assert_eq!(apply(&mut p, old, 1, 0, 123), Err(-EINVAL));
        assert_eq!(snapshot(&mut p), initial);
        p.vfs
            .with_mounts(|t| t.remount("/tmp/view/sub", mounts::MS_RDONLY))
            .unwrap();
        p.vfs = p.vfs.unshare_mounts(true);
        let before = snapshot(&mut p);
        assert_eq!(apply(&mut p, old, 1, 0, 0), Err(-ENOENT));
        let current = pin(&mut p, "/tmp/view");
        assert_eq!(
            apply(
                &mut p,
                current,
                MOUNT_ATTR_NODEV,
                MOUNT_ATTR_RDONLY,
                mounts::MS_SHARED
            ),
            Err(-EPERM)
        );
        assert_eq!(snapshot(&mut p), before);
        p.vfs.rmdir("/tmp", "child").unwrap();
        p.vfs.mkdir("/tmp", "child").unwrap();
        // Delete and replace the backing root of a fresh pinned bind.
        p.vfs.mkdir("/tmp", "alias").unwrap();
        p.bind_paths("/tmp/child", "/tmp/alias", false).unwrap();
        let gone = pin(&mut p, "/tmp/alias");
        p.vfs.rmdir("/tmp", "child").unwrap();
        p.vfs.mkdir("/tmp", "child").unwrap();
        let before = snapshot(&mut p);
        assert_eq!(apply(&mut p, gone, 1, 0, 0), Err(-ENOENT));
        assert_eq!(snapshot(&mut p), before);
    }

    #[test]
    fn covered_mount_fd_changes_original_and_rejects_detached_pin() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20).unshare_mounts(false));
        for name in ["src", "view"] {
            p.vfs.mkdir("/tmp", name).unwrap();
        }
        let view = "/tmp/view";
        p.bind_paths("/tmp/src", view, false).unwrap();
        let fd = p.open_path(view, O_PATH | O_DIRECTORY_FLAG).unwrap() as i64;
        let backing = p.vfs.with_mounts(|t| t.mount_fs("tmpfs", view, 0)).unwrap();
        p.vfs.mkdir_backing(&backing).unwrap();
        let apply = |p: &mut ProcessContext| {
            p.apply_mount_attrs(fd, String::new(), AT_EMPTY_PATH, MOUNT_ATTR_RDONLY, 0, 0)
        };
        apply(&mut p).unwrap();
        p.vfs.write_file(view, "writable", b"x").unwrap();
        p.vfs
            .with_mounts(|t| t.umount(view, mounts::MNT_DETACH))
            .unwrap();
        assert_eq!(
            p.vfs
                .write_file(view, "blocked", b"x")
                .unwrap_err()
                .to_errno(),
            crate::vfs::VfsError::ReadOnly.to_errno()
        );
        p.vfs.write_file("/tmp/src", "writable", b"x").unwrap();
        p.vfs
            .with_mounts(|t| t.umount(view, mounts::MNT_DETACH))
            .unwrap();
        p.bind_paths("/tmp/src", view, false).unwrap();
        assert_eq!(apply(&mut p), Err(-ENOENT));
        p.vfs.write_file(view, "replacement", b"x").unwrap();
    }

    #[test]
    fn mount_attr_bits_map_to_ms_flags() {
        assert_eq!(attr_to_ms(MOUNT_ATTR_RDONLY), mounts::MS_RDONLY);
        assert_eq!(
            attr_to_ms(MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC),
            mounts::MS_NOSUID | mounts::MS_NODEV | mounts::MS_NOEXEC
        );
        assert_eq!(attr_to_ms(0x70), 0);
    }
}
