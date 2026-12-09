//! Constrained non-creating lookups. The verified component walker works
//! entirely in root-relative coordinates, including after symlink expansion.
use super::*;
use crate::pathwalk::{MAXSYMLINKS, Node, PATH_MAX, WalkError, walk};

type Opened = (String, u32, Option<(String, Arc<OpenToken>)>);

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

impl CowVfs {
    /// Open a VFS inode beneath a canonical namespace directory. Never pass the
    /// display name to an unconstrained open: use the captured regular-file key.
    pub fn open_rooted(&self, root: &str, raw: &str, follow: bool) -> Result<Opened, VfsError> {
        if !crate::mounts::is_normalized(root) || root.as_bytes().contains(&0) {
            return Err(VfsError::InvalidPath);
        }
        let mounts = self.mounts.as_ref().map(|m| m.lock());
        let mut st = self.inner.lock();
        let backing = |p: &str| match &mounts {
            Some(m) => m
                .resolve(p)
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
        let mode = st.st_mode("/", &b)?;
        Ok((ns, mode, st.open_handle(&b)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
