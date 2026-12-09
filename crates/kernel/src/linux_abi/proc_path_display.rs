//! Readlink output is descriptive. Mount and open must consume object identity instead.
use super::*;
use alloc::string::ToString;

impl ProcessContext {
    pub(super) fn own_path_fd_display(&self, dirfd: i64, raw: &str) -> Option<String> {
        let proc_root;
        let owned_tail;
        let (root, tail) = if let Some(tail) = raw.strip_prefix("/proc/") {
            proc_root = self.vfs.open_rooted_pinned("/", "/proc", true).ok()?.3?;
            (&proc_root, tail)
        } else {
            let FdEntry::Path(d) = self.fd_entry(dirfd as i32 as usize)? else {
                return None;
            };
            match &d.object {
                PathObject::Directory(root) => (root, raw),
                PathObject::ProcDirectory {
                    pid,
                    ns: false,
                    root,
                    ..
                } if *pid == self.pid => {
                    owned_tail = alloc::format!("self/{raw}");
                    (root, owned_tail.as_str())
                }
                _ => return None,
            }
        };
        let (who, digits) = tail.split_once("/fd/")?;
        if who != "self" && who != self.vpid.to_string() {
            return None;
        }
        let n = digits.parse::<usize>().ok()?;
        if n.to_string() != digits || !self.vfs.proc_child_visible(root, tail) {
            return None;
        }
        let FdEntry::Path(d) = self.fd_entry(n)? else {
            return None;
        };
        match &d.object {
            PathObject::Directory(pin) => self.vfs.directory_display(pin).ok(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn own_directory_fd_readlink_uses_pinned_name_only_for_display() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.mkdir("/tmp", "old").unwrap();
        let fd = p.open_path("/tmp/old", O_PATH | O_DIRECTORY_FLAG).unwrap();
        let link = alloc::format!("/proc/self/fd/{fd}");
        assert_eq!(
            p.own_path_fd_display(-100, &link).as_deref(),
            Some("/tmp/old")
        );
        p.vfs.rename("/tmp", "old", "new", false).unwrap();
        p.vfs.mkdir("/tmp", "old").unwrap();
        assert_eq!(
            p.own_path_fd_display(-100, &link).as_deref(),
            Some("/tmp/new")
        );
        assert!(
            p.own_path_fd_display(-100, &alloc::format!("/proc/999/fd/{fd}"))
                .is_none()
        );
    }
}
