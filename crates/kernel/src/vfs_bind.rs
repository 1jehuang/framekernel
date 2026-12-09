//! Resolve both operands and publish the bind as one mount-table/VFS transaction.
use super::*;

impl CowVfs {
    pub(crate) fn set_mount_attrs(
        &self,
        name: &str,
        pin: Option<&DirectoryPin>,
        rec: bool,
        set: u64,
        clr: u64,
        prop: u64,
    ) -> Result<(), i64> {
        let ns = self.mounts.as_ref().ok_or(-1i64)?;
        let mut table = ns.lock();
        let st = self.inner.lock();
        let name = match pin {
            Some(pin) => {
                if !pin
                    .mount_ns
                    .as_ref()
                    .is_some_and(|old| old.ptr_eq(&Arc::downgrade(ns)))
                {
                    return Err(-2);
                }
                // A covering mount may hide the original target name. The fd
                // still designates the old mount, not its visible replacement.
                let mount = table
                    .mounts()
                    .iter()
                    .find(|m| m.id == pin.mount)
                    .ok_or(-2i64)?;
                let backing = st.inos.dir_name.get(&pin.id).ok_or(-2i64)?;
                let is_root = match mount.source_id {
                    Some(id) => id == pin.id,
                    None => mount.source.as_str() == backing,
                };
                if !is_root {
                    return Err(-22);
                }
                return table.setattr_id(pin.mount, set, clr, prop, rec);
            }
            None => {
                Self::walk_locked(&st, Some(&table), "/", name, true).map_err(|e| e.to_errno())?
            }
        };
        let resolved = st.resolve_mount(&table, &name)?;
        if !table
            .mounts()
            .iter()
            .any(|m| m.id == resolved.mount && m.target == name)
        {
            return Err(-22);
        }
        table.setattr_id(resolved.mount, set, clr, prop, rec)
    }

    pub(crate) fn bind_paths(
        &self,
        cwd: &str,
        src: (&str, Option<&DirectoryPin>),
        dst: (&str, Option<&DirectoryPin>),
        rec: bool,
    ) -> Result<(), i64> {
        let mut table = self.mounts.as_ref().ok_or(-1i64)?.lock();
        let mut st = self.inner.lock();
        let resolve = |(raw, pin): (&str, Option<&DirectoryPin>)| -> Result<(String, bool), i64> {
            let name = if let Some(pin) = pin {
                // The synthetic fd entry must be reachable through this proc view.
                let proc = st.resolve_mount(&table, "/proc")?;
                if proc.backing != "/proc" || !st.is_dir("/", "/proc") {
                    return Err(-2);
                }
                for (end, _) in raw
                    .match_indices('/')
                    .skip(2)
                    .chain(core::iter::once((raw.len(), "")))
                {
                    let part = &raw[..end];
                    let r = st.resolve_mount(&table, part)?;
                    if r.mount != proc.mount || r.backing != part || st.lookup_entry(part).is_some()
                    {
                        return Err(-2);
                    }
                }
                self.pin_base(&st, Some(&table), pin)
                    .map_err(|e| e.to_errno())?
            } else {
                Self::walk_locked(&st, Some(&table), cwd, raw, true).map_err(|e| e.to_errno())?
            };
            let backing = st.resolve_mount(&table, &name)?.backing;
            match st.kind(&backing) {
                Kind::Absent => Err(-2),
                kind => Ok((name, kind == Kind::Dir)),
            }
        };
        let (source, source_dir) = resolve(src)?;
        let (target, target_dir) = resolve(dst)?;
        if source_dir != target_dir {
            return Err(-20);
        }
        // We do not have persistent mount-root identity for non-directories.
        if !source_dir {
            return Err(-95);
        }
        let r = st.resolve_mount(&table, &source)?;
        let id = st.directory_id(&r.backing);
        table.bind_resolved(&source, &target, rec, r, id)
    }
}

impl VfsState {
    pub(in crate::vfs) fn resolve_mount(
        &self,
        m: &crate::mounts::MountTable,
        path: &str,
    ) -> Result<crate::mounts::Resolved, i64> {
        m.resolve_with(path, |id| self.inos.dir_name.get(&id).map(String::as_str))
    }
    pub(super) fn directory_id(&mut self, b: &str) -> u64 {
        match self.inos.dir_id.get(b) {
            Some(&id) => id,
            None => {
                let id = fresh_ino();
                let t = Arc::make_mut(&mut self.inos);
                t.dir_id.insert(b.to_string(), id);
                t.dir_name.insert(id, b.to_string());
                id
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_bind_tracks_directory_across_replacement_and_snapshot() {
        let mut v = CowVfs::new(1 << 20).unshare_mounts(false);
        for n in ["src", "tree", "tree/view", "copy"] {
            v.mkdir("/tmp", n).unwrap();
        }
        v.write_file("/tmp/src", "marker", b"original").unwrap();
        let unpinned = v.snapshot();
        v.bind_paths("/tmp", ("src", None), ("tree/view", None), false)
            .unwrap();
        v.bind_paths("/tmp", ("tree", None), ("copy", None), true)
            .unwrap();
        let ns = v.unshare_mounts(false);
        let pinned = v.snapshot();
        let mut fork = v.fork();
        v.rename("/tmp", "src", "moved", false).unwrap();
        v.mkdir("/tmp", "src").unwrap();
        v.write_file("/tmp/src", "marker", b"replacement").unwrap();
        for view in ["/tmp/tree/view", "/tmp/copy/view"] {
            assert_eq!(&*ns.read_file(view, "marker").unwrap(), b"original");
        }
        v.write_file("/tmp/copy/view", "marker", b"changed")
            .unwrap();
        assert_eq!(&*v.read_file("/tmp/moved", "marker").unwrap(), b"changed");
        assert_eq!(&*v.read_file("/tmp/src", "marker").unwrap(), b"replacement");
        assert_eq!(
            &*fork.read_file("/tmp/copy/view", "marker").unwrap(),
            b"original"
        );
        fork.unlink("/tmp/src", "marker").unwrap();
        fork.rmdir("/tmp", "src").unwrap();
        fork.mkdir("/tmp", "src").unwrap();
        assert!(!fork.is_dir("/tmp", "tree/view"));
        v.rollback(&pinned);
        assert_eq!(
            &*ns.read_file("/tmp/tree/view", "marker").unwrap(),
            b"original"
        );
        // No directory identity in this snapshot. The still-installed mount
        // must fail closed, even though its installation-time spelling exists.
        v.rollback(&unpinned);
        assert!(ns.read_file("/tmp/copy/view", "marker").is_err());
        assert_eq!(&*v.read_file("/tmp/src", "marker").unwrap(), b"original");
    }
}
