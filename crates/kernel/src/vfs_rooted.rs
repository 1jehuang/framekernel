//! Constrained non-creating lookups. The verified component walker works
//! entirely in root-relative coordinates, including after symlink expansion.
use super::*;
use crate::pathwalk::{MAXSYMLINKS, Node, PATH_MAX, WalkError, walk};

#[path = "vfs_bind.rs"]
mod bind;

type Opened = (String, u32, Option<(String, Arc<OpenToken>)>);

/// A live directory object in a particular mount view, never its display name.
#[derive(Clone, Debug)]
pub struct DirectoryPin {
    id: u64,
    ino: u64,
    mount: u32,
    mount_ns: Option<alloc::sync::Weak<SpinLock<crate::mounts::MountTable>>>,
}

impl DirectoryPin {
    /// Linux stat identity, including after this name has been unlinked.
    pub fn ino(&self) -> u64 {
        self.ino
    }
}

type Pinned = (
    String,
    u32,
    Option<(String, Arc<OpenToken>)>,
    Option<DirectoryPin>,
    Option<(u64, LinkTarget)>,
);

fn proc_magic(path: &str) -> bool {
    let Some((task, entry)) = path.strip_prefix("/proc/").and_then(|s| s.split_once('/')) else {
        return false;
    };
    (matches!(task, "self" | "thread-self") || task.parse::<u32>().is_ok())
        && (matches!(entry, "exe" | "root" | "cwd")
            || entry
                .strip_prefix("fd/")
                .is_some_and(|n| n.parse::<u32>().is_ok())
            || entry.starts_with("ns/")
            || entry.starts_with("map_files/"))
}

// Only known synthetic directories can satisfy a non-final component. In
// particular, `/proc/missing/../...` must not fold away a failed lookup.
fn pseudo_dir(path: &str) -> bool {
    if matches!(
        path,
        "/proc" | "/sys" | "/dev" | "/sys/fs" | "/sys/fs/cgroup"
    ) {
        return true;
    }
    let Some(rest) = path.strip_prefix("/proc/") else {
        return false;
    };
    let (task, entry) = rest.split_once('/').unwrap_or((rest, ""));
    (matches!(task, "self" | "thread-self") || task.parse::<u32>().is_ok())
        && matches!(entry, "" | "fd" | "ns" | "map_files")
}

pub(crate) enum DirectoryMutation<'a> {
    Mkdir(u16),
    Unlink(bool),
    Symlink(&'a [u8]),
    Rename(&'a DirectoryPin, &'a str, bool),
}

impl CowVfs {
    /// Open a VFS inode beneath a canonical namespace directory. Never pass the
    /// display name to an unconstrained open: use the captured regular-file key.
    pub fn open_rooted(&self, root: &str, raw: &str, follow: bool) -> Result<Opened, VfsError> {
        let (name, mode, file, _, _) = self.open_rooted_pinned(root, raw, follow)?;
        Ok((name, mode, file))
    }

    /// Select the final object while holding both namespace locks. The returned
    /// string is for display, not authorization or a second open.
    pub fn open_rooted_pinned(
        &self,
        root: &str,
        raw: &str,
        follow: bool,
    ) -> Result<Pinned, VfsError> {
        if !crate::mounts::is_normalized(root) || root.as_bytes().contains(&0) {
            return Err(VfsError::InvalidPath);
        }
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        self.rooted_locked(&mut self.inner.lock(), mounts.as_deref(), root, raw, follow)
    }

    /// Reconstruct the pinned directory's name in its original mount view and
    /// walk without releasing either lock. A removed, covered or detached root
    /// fails closed rather than walking the new occupant of its former name.
    pub fn open_from_directory(
        &self,
        pin: &DirectoryPin,
        raw: &str,
        follow: bool,
    ) -> Result<Pinned, VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut st = self.inner.lock();
        let root = self.pin_base(&st, mounts.as_deref(), pin)?;
        self.rooted_locked(&mut st, mounts.as_deref(), &root, raw, follow)
    }

    /// Recognize an exact synthetic entry under the original proc mount, not a
    /// replacement, symlink, whiteout, or nested mount. No lexical folding.
    pub(crate) fn proc_child_visible(&self, pin: &DirectoryPin, tail: &str) -> bool {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let st = self.inner.lock();
        if self.pin_base(&st, mounts.as_deref(), pin).as_deref() != Ok("/proc")
            || st.inos.pins.store().name(pin.id).map(String::as_str) != Some("/proc")
        {
            return false;
        }
        let mut path = String::from("/proc");
        for component in tail.split('/') {
            path.push('/');
            path.push_str(component);
            if st.lookup_entry(&path).is_some()
                || mounts.as_deref().is_some_and(|m| {
                    !st.resolve_mount(m, &path)
                        .is_ok_and(|r| r.mount == pin.mount && r.backing == path)
                })
            {
                return false;
            }
        }
        true
    }

    /// Current visible name for readlink output only, never a mount operand.
    pub(crate) fn directory_display(&self, pin: &DirectoryPin) -> Result<String, VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        self.pin_base(&self.inner.lock(), mounts.as_deref(), pin)
    }

    fn pin_base(
        &self,
        st: &VfsState,
        mounts: Option<&crate::mounts::MountTable>,
        pin: &DirectoryPin,
    ) -> Result<String, VfsError> {
        let name = st.inos.pins.store().name(pin.id).ok_or(VfsError::NotFound)?;
        let root = match mounts {
            None if pin.mount == 1 => name.clone(),
            Some(m) => {
                if pin.mount != 1
                    && !pin
                        .mount_ns
                        .as_ref()
                        .zip(self.mounts.as_ref())
                        .is_some_and(|(old, cur)| old.ptr_eq(&Arc::downgrade(cur)))
                {
                    return Err(VfsError::NotFound);
                }
                let mount = m
                    .mounts()
                    .iter()
                    .find(|v| v.id == pin.mount)
                    .ok_or(VfsError::NotFound)?;
                let source = match mount.source_id {
                    Some(id) => st
                        .inos
                        .pins
                        .store()
                        .name(id)
                        .ok_or(VfsError::NotFound)?
                        .as_str(),
                    None => &mount.source,
                };
                if !crate::mounts::is_under(name, source) {
                    return Err(VfsError::NotFound);
                }
                let offset = crate::mount_path::strip_at(name.as_bytes(), source.as_bytes());
                let ns = crate::mounts::join_under(&mount.target, &name[offset..]);
                let resolved = st.resolve_mount(m, &ns).map_err(|_| VfsError::NotFound)?;
                if resolved.mount != pin.mount || resolved.backing != *name {
                    return Err(VfsError::NotFound);
                }
                ns
            }
            None => return Err(VfsError::NotFound),
        };
        Ok(root)
    }

    /// Ordinary *at semantics: absolute symlink targets and `..` are relative
    /// to the namespace, unlike RESOLVE_IN_ROOT. Consume the result under lock.
    pub fn open_at_directory(
        &self,
        pin: &DirectoryPin,
        raw: &str,
        follow: bool,
    ) -> Result<Pinned, VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut st = self.inner.lock();
        let base = self.pin_base(&st, mounts.as_deref(), pin)?;
        let ns = Self::walk_locked(&st, mounts.as_deref(), &base, raw, follow)?;
        let b = match mounts.as_deref() {
            Some(m) => {
                st.resolve_mount(m, &ns)
                    .map_err(|_| VfsError::NotFound)?
                    .backing
            }
            None => ns.clone(),
        };
        self.pin_final(&mut st, mounts.as_deref(), ns, b)
    }

    pub(crate) fn mutate_at_directory(
        &self,
        pin: &DirectoryPin,
        raw: &str,
        op: DirectoryMutation<'_>,
    ) -> Result<(), VfsError> {
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut st = self.inner.lock();
        let resolve = |pin, raw: &str| {
            let base = self.pin_base(&st, mounts.as_deref(), pin)?;
            let ns = Self::walk_locked(&st, mounts.as_deref(), &base, raw, false)?;
            match mounts.as_deref() {
                Some(m) => {
                    let r = st.resolve_mount(m, &ns).map_err(|_| VfsError::NotFound)?;
                    if r.flags & crate::mounts::MS_RDONLY != 0 {
                        return Err(VfsError::ReadOnly);
                    }
                    Ok((r.mount, r.backing))
                }
                None => Ok((1, ns)),
            }
        };
        let (mount, path) = resolve(pin, raw)?;
        match op {
            DirectoryMutation::Mkdir(mode) => st.mkdir_mode("/", &path, mode),
            DirectoryMutation::Unlink(true) => st.rmdir("/", &path),
            DirectoryMutation::Unlink(false) => st.unlink("/", &path),
            DirectoryMutation::Symlink(target) => {
                if target.is_empty() {
                    return Err(VfsError::NotFound);
                }
                if target.len() >= PATH_MAX {
                    return Err(VfsError::NameTooLong);
                }
                let result = st.symlink("/", &path, target);
                self.links.store(st.links, Ordering::Release);
                result
            }
            DirectoryMutation::Rename(dst, new, noreplace) => {
                let (m, target) = resolve(dst, new)?;
                if m != mount {
                    return Err(VfsError::CrossDevice);
                }
                st.rename("/", &path, &target, noreplace)
            }
        }
    }

    fn rooted_locked(
        &self,
        st: &mut VfsState,
        mounts: Option<&crate::mounts::MountTable>,
        root: &str,
        raw: &str,
        follow: bool,
    ) -> Result<Pinned, VfsError> {
        let backing = |p: &str| match &mounts {
            Some(m) => st
                .resolve_mount(m, p)
                .map(|r| r.backing)
                .map_err(|_| VfsError::NotFound),
            None => Ok(String::from(p)),
        };
        let dir = backing(root)?;
        if st.st_mode("/", &dir)? & 0o170000 != 0o040000 {
            return Err(VfsError::NotDir);
        }
        let join = |p: &str| {
            if p == "/" {
                String::from(root)
            } else {
                format!("{}{p}", root.trim_end_matches('/'))
            }
        };
        let mut out = alloc::vec![0; PATH_MAX];
        let mut scratch = alloc::vec![0; PATH_MAX];
        let mut magic = false;
        let w = walk(
            b"/",
            raw.as_bytes(),
            follow,
            MAXSYMLINKS,
            |p| {
                let Ok(p) = core::str::from_utf8(p) else {
                    return Node::Missing;
                };
                let ns = join(p);
                let Ok(b) = backing(&ns) else {
                    return Node::Missing;
                };
                if proc_magic(&b) || proc_magic(&ns) {
                    magic = true;
                    return Node::Missing;
                }
                walk_node(st.lookup_entry(&b), pseudo_dir(&b))
            },
            &mut out,
            &mut scratch,
        );
        if magic {
            return Err(VfsError::Loop);
        }
        let w = w.map_err(|e| match e {
            WalkError::Loop => VfsError::Loop,
            WalkError::NotFound => VfsError::NotFound,
            WalkError::NotDir => VfsError::NotDir,
            WalkError::NameTooLong => VfsError::NameTooLong,
            WalkError::Invalid => VfsError::InvalidPath,
        })?;
        if w.missing {
            return Err(VfsError::NotFound);
        }
        let ns = join(core::str::from_utf8(&out[..w.len]).map_err(|_| VfsError::InvalidPath)?);
        let b = backing(&ns)?;
        self.pin_final(st, mounts, ns, b)
    }

    fn pin_final(
        &self,
        st: &mut VfsState,
        mounts: Option<&crate::mounts::MountTable>,
        ns: String,
        b: String,
    ) -> Result<Pinned, VfsError> {
        let mode = st.st_mode("/", &b)?;
        let pin = if mode & 0o170000 == 0o040000 {
            let ino = st.ino(&b);
            let id = st.directory_id(&b);
            let mount = match mounts {
                Some(m) => {
                    st.resolve_mount(m, &ns)
                        .map_err(|_| VfsError::NotFound)?
                        .mount
                }
                None => 1,
            };
            Some(DirectoryPin {
                id,
                ino,
                mount,
                mount_ns: self.mounts.as_ref().map(Arc::downgrade),
            })
        } else {
            None
        };
        let link = match st.lookup_entry(&b) {
            Some(OverlayEntry::Symlink(target)) => Some((st.ino(&b), target.clone())),
            _ => None,
        };
        Ok((ns, mode, st.open_handle(&b), pin, link))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rooted_directory_mutations_follow_the_object_not_replacement() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "old").unwrap();
        let pin = v
            .open_rooted_pinned("/tmp", "old", true)
            .unwrap()
            .3
            .unwrap();
        v.rename("/tmp", "old", "moved", false).unwrap();
        v.mkdir("/tmp", "old").unwrap();
        let modify = |raw: &str, op| v.mutate_at_directory(&pin, raw, op);
        modify("child", DirectoryMutation::Mkdir(0o700)).unwrap();
        modify("link", DirectoryMutation::Symlink(b"/tmp/moved/child")).unwrap();
        let named = v.open_at_directory(&pin, "link", true).unwrap().3.unwrap();
        assert_eq!(named.ino(), v.ino("/tmp/moved/child"));
        assert!(!v.is_dir("/tmp/old", "child"));
        modify("child", DirectoryMutation::Rename(&pin, "renamed", false)).unwrap();
        assert_eq!(
            v.open_from_directory(&named, ".", true).unwrap().0,
            "/tmp/moved/renamed"
        );
        modify("renamed", DirectoryMutation::Unlink(true)).unwrap();
        assert!(matches!(
            v.mutate_at_directory(&named, "x", DirectoryMutation::Mkdir(0o755)),
            Err(VfsError::NotFound)
        ));
        modify("link", DirectoryMutation::Unlink(false)).unwrap();
    }

    #[test]
    fn open_at_directory_walks_dotdot_from_the_moved_pin() {
        let mut v = CowVfs::new(10000);
        for parent in ["old", "new"] {
            v.mkdir("/tmp", parent).unwrap();
            v.mkdir("/tmp", &format!("{parent}/peer")).unwrap();
        }
        v.mkdir("/tmp/old", "dir").unwrap();
        let (saved_path, _, _, pin, _) = v.open_rooted_pinned("/tmp", "old/dir", true).unwrap();
        let pin = pin.unwrap();
        v.rename("/tmp", "old/dir", "new/dir", false).unwrap();
        v.mkdir("/tmp/old", "dir").unwrap();
        assert_ne!(v.ino(&saved_path), pin.ino());

        // Walking from the saved path would also succeed, but reach the wrong peer.
        let (path, _, _, peer, _) = v.open_at_directory(&pin, "../peer", true).unwrap();
        assert_eq!(path, "/tmp/new/peer");
        assert_eq!(peer.unwrap().ino(), v.ino("/tmp/new/peer"));

        // Replacing the moved base must invalidate even a walk starting with `..`.
        v.rename("/tmp", "old/dir", "new/dir", false).unwrap();
        assert!(matches!(
            v.open_at_directory(&pin, "../peer", true),
            Err(VfsError::NotFound)
        ));
    }

    /// Rename/unlink racing a pinned base: the pin follows its directory,
    /// and a pin of a name renamed over never reaches the replacement.
    #[test]
    fn pins_follow_renames_and_die_with_rename_over() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "a").unwrap();
        v.mkdir("/tmp", "b").unwrap();
        v.mkdir("/tmp/a", "in_a").unwrap();
        let (_, _, _, pa, _) = v.open_rooted_pinned("/tmp", "a", true).unwrap();
        let (_, _, _, pb, _) = v.open_rooted_pinned("/tmp", "b", true).unwrap();
        let (pa, pb) = (pa.unwrap(), pb.unwrap());
        // a replaces b: b's pin must not now designate a's directory.
        v.rename("/tmp", "a", "b", false).unwrap();
        assert!(matches!(
            v.open_from_directory(&pb, "in_a", true),
            Err(VfsError::NotFound)
        ));
        // a's pin followed it to /tmp/b.
        assert!(v.open_from_directory(&pa, "in_a", true).is_ok());
    }

    #[test]
    fn rooted_directory_churn_does_not_accumulate_path_records() {
        let mut v = CowVfs::new(10000);
        for i in 0..32 {
            let name = format!("d{i}");
            v.mkdir("/tmp", &name).unwrap();
            let (_, _, _, pin, _) = v.open_rooted_pinned("/tmp", &name, true).unwrap();
            v.rmdir("/tmp", &name).unwrap();
            assert!(matches!(
                v.open_from_directory(&pin.unwrap(), ".", true),
                Err(VfsError::NotFound)
            ));
        }
        let st = v.inner.lock();
        assert!(st.inos.pins.store().ids.is_empty() && st.inos.pins.store().names.is_empty());
        assert!(st.inos.dir_birth.is_empty() && st.inos.by_path.is_empty());
    }
    #[test]
    fn rooted_directory_rollback_restores_only_captured_identity() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "dir").unwrap();
        let pin = |v: &CowVfs| {
            v.open_rooted_pinned("/tmp", "dir", true)
                .unwrap()
                .3
                .unwrap()
        };
        let original = pin(&v);
        let snap = v.snapshot();
        v.rmdir("/tmp", "dir").unwrap();
        v.mkdir("/tmp", "dir").unwrap();
        let replacement = pin(&v);
        assert_ne!(original.ino(), replacement.ino());
        v.rollback(&snap);
        assert_eq!(
            v.open_from_directory(&original, ".", true).unwrap().0,
            "/tmp/dir"
        );
        assert!(matches!(
            v.open_from_directory(&replacement, ".", true),
            Err(VfsError::NotFound)
        ));
    }
    #[test]
    fn rooted_directory_follows_ancestor_rename_but_not_replacement() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "old").unwrap();
        v.mkdir("/tmp/old", "dir").unwrap();
        let pin = v
            .open_rooted_pinned("/tmp", "old/dir", true)
            .unwrap()
            .3
            .unwrap();
        v.rename("/tmp", "old", "moved", false).unwrap();
        v.mkdir("/tmp", "old").unwrap();
        v.mkdir("/tmp/old", "dir").unwrap();
        assert_eq!(
            v.open_from_directory(&pin, "/../.", true).unwrap().0,
            "/tmp/moved/dir"
        );
        v.rename("/tmp", "old/dir", "moved/dir", false).unwrap();
        assert!(matches!(
            v.open_from_directory(&pin, ".", true),
            Err(VfsError::NotFound)
        ));
        let pin = v
            .open_rooted_pinned("/tmp", "moved/dir", true)
            .unwrap()
            .3
            .unwrap();
        v.rmdir("/tmp/moved", "dir").unwrap();
        v.mkdir("/tmp/moved", "dir").unwrap();
        assert!(matches!(
            v.open_from_directory(&pin, ".", true),
            Err(VfsError::NotFound)
        ));
    }

    #[test]
    fn rooted_directory_rejects_shadowing_bind_mount() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "dir").unwrap();
        v.with_mounts(|m| m.bind("/tmp", "/workspace", false))
            .unwrap();
        let pin = v
            .open_rooted_pinned("/workspace", "dir", true)
            .unwrap()
            .3
            .unwrap();
        v.rename("/tmp", "dir", "moved", false).unwrap();
        assert_eq!(
            v.open_from_directory(&pin, ".", true).unwrap().0,
            "/workspace/moved"
        );
        v.with_mounts(|m| m.bind("/dev", "/workspace/moved", false))
            .unwrap();
        assert!(matches!(
            v.open_from_directory(&pin, ".", true),
            Err(VfsError::NotFound)
        ));
    }
    #[test]
    fn rooted_walk_checks_bind_backing_and_rebases_absolute_link_targets() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "alias").unwrap();
        v.mkdir("/tmp", "proc-view").unwrap();
        v.write_file("/tmp", "leaf", b"inside").unwrap();
        v.symlink(b"/leaf", "/workspace", "absolute").unwrap();
        v.with_mounts(|m| m.bind("/workspace", "/tmp/alias", false))
            .unwrap();
        v.with_mounts(|m| m.bind("/proc", "/tmp/proc-view", false))
            .unwrap();
        let (name, _, pinned) = v.open_rooted("/tmp", "alias/absolute", true).unwrap();
        assert_eq!(name, "/tmp/leaf");
        assert!(pinned.is_some());
        assert!(matches!(
            v.open_rooted("/tmp", "proc-view/thread-self/fd/3/..", true),
            Err(VfsError::Loop)
        ));
    }

    #[test]
    fn rooted_walk_checks_mount_backing_and_restarts_links_in_namespace() {
        let mut v = CowVfs::new(10000);
        v.mkdir("/tmp", "view").unwrap();
        v.mkdir("/tmp", "source").unwrap();
        v.write_file("/tmp", "leaf", b"root").unwrap();
        v.symlink(b"/leaf", "/tmp/source", "absolute").unwrap();
        v.with_mounts(|m| m.bind("/tmp/source", "/tmp/view", false))
            .unwrap();
        assert_eq!(
            v.open_rooted("/tmp", "view/absolute", true).unwrap().0,
            "/tmp/leaf"
        );
        v.with_mounts(|m| m.bind("/proc/self/fd/1", "/tmp/view", false))
            .unwrap();
        assert!(matches!(
            v.open_rooted("/tmp", "view/../leaf", true),
            Err(VfsError::Loop)
        ));
        assert!(matches!(
            v.open_rooted("/", "/proc/missing/../../tmp/leaf", true),
            Err(VfsError::NotFound)
        ));
    }
    #[test]
    fn rooted_walk_anchors_absolute_targets_and_pins_regular_file() {
        let mut v = CowVfs::new(10000);
        v.write_file("/tmp", "leaf", b"inside").unwrap();
        v.symlink(b"/../../leaf", "/tmp", "link").unwrap();
        let (name, _, handle) = v.open_rooted("/tmp", "/../../link", true).unwrap();
        assert_eq!(name, "/tmp/leaf");
        let (key, _token) = handle.unwrap();
        v.rename("/tmp", "leaf", "saved", false).unwrap();
        v.write_file("/tmp", "leaf", b"replacement").unwrap();
        assert_eq!(&*v.read_file("/", &key).unwrap(), b"inside");
        assert!(matches!(
            v.open_rooted("/tmp", "absent/../leaf", true),
            Err(VfsError::NotFound)
        ));
        assert!(matches!(
            v.open_rooted("/tmp", "leaf/..", true),
            Err(VfsError::NotDir)
        ));
        v.symlink(b"/proc/self/fd/0", "/tmp", "magic").unwrap();
        assert!(matches!(
            v.open_rooted("/", "/tmp/magic/../tmp", true),
            Err(VfsError::Loop)
        ));
    }
}
