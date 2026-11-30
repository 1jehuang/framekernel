//! Snapshot-native Content-Addressed / Copy-on-Write VFS (100% safe Rust).
//!
//! Each sandbox owns a mutable `overlay` stacked over an immutable chain of
//! `Arc<VfsLayer>` snapshots. Taking a snapshot, forking a parallel sandbox,
//! or rolling back a destructive command is O(1) with zero file copying.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    AlreadyExists,
    IsDir,
    NotDir,
    InvalidPath,
    QuotaExceeded,
}

impl VfsError {
    /// Convert to negative Linux x86_64 errno.
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::NotFound => -2,       // -ENOENT
            Self::AlreadyExists => -17, // -EEXIST
            Self::NotDir => -20,        // -ENOTDIR
            Self::IsDir => -21,         // -EISDIR
            Self::InvalidPath => -22,   // -EINVAL
            Self::QuotaExceeded => -28, // -ENOSPC
        }
    }
}

#[derive(Debug, Clone)]
enum OverlayEntry {
    File(Arc<[u8]>),
    Dir,
    Whiteout,
}

#[derive(Debug)]
struct VfsLayer {
    parent: Option<Arc<VfsLayer>>,
    entries: BTreeMap<String, OverlayEntry>,
}

/// An immutable, O(1)-cloneable filesystem snapshot handle.
#[derive(Debug, Clone)]
pub struct VfsSnapshot {
    layer: Option<Arc<VfsLayer>>,
}

/// Per-sandbox Copy-on-Write filesystem with quota enforcement.
#[derive(Debug)]
pub struct CowVfs {
    base: Option<Arc<VfsLayer>>,
    overlay: BTreeMap<String, OverlayEntry>,
    delta_bytes: usize,
    max_delta_bytes: usize,
}

impl CowVfs {
    /// Create a fresh empty CoW VFS with a writable delta quota (in bytes).
    pub fn new(max_delta_bytes: usize) -> Self {
        let mut vfs = Self {
            base: None,
            overlay: BTreeMap::new(),
            delta_bytes: 0,
            max_delta_bytes,
        };
        vfs.overlay.insert(String::from("/"), OverlayEntry::Dir);
        vfs.overlay.insert(String::from("/dev"), OverlayEntry::Dir);
        vfs.overlay.insert(String::from("/proc"), OverlayEntry::Dir);
        vfs.overlay.insert(String::from("/tmp"), OverlayEntry::Dir);
        vfs.overlay
            .insert(String::from("/workspace"), OverlayEntry::Dir);
        vfs
    }

    /// Normalize a path relative to `cwd`, strictly clamping `..` at `/`.
    /// Guarantees the resolved path always starts with `/` and can never escape root.
    pub fn normalize_path(cwd: &str, raw: &str) -> Result<String, VfsError> {
        if raw.is_empty() || raw.contains('\0') {
            return Err(VfsError::InvalidPath);
        }
        let mut parts: Vec<&str> = Vec::new();
        if !raw.starts_with('/') {
            for seg in cwd.split('/') {
                if !seg.is_empty() && seg != "." {
                    if seg == ".." {
                        parts.pop();
                    } else {
                        parts.push(seg);
                    }
                }
            }
        }
        for seg in raw.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                parts.pop();
            } else {
                parts.push(seg);
            }
        }
        if parts.is_empty() {
            return Ok(String::from("/"));
        }
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        Ok(out)
    }

    fn lookup_entry(&self, path: &str) -> Option<&OverlayEntry> {
        if let Some(e) = self.overlay.get(path) {
            return match e {
                OverlayEntry::Whiteout => None,
                other => Some(other),
            };
        }
        let mut cur = self.base.as_deref();
        while let Some(layer) = cur {
            if let Some(e) = layer.entries.get(path) {
                return match e {
                    OverlayEntry::Whiteout => None,
                    other => Some(other),
                };
            }
            cur = layer.parent.as_deref();
        }
        None
    }

    /// Freeze the current mutable overlay into an immutable `VfsSnapshot` in O(1).
    pub fn snapshot(&mut self) -> VfsSnapshot {
        if !self.overlay.is_empty() {
            let entries = core::mem::take(&mut self.overlay);
            let layer = Arc::new(VfsLayer {
                parent: self.base.take(),
                entries,
            });
            self.base = Some(layer);
        }
        VfsSnapshot {
            layer: self.base.clone(),
        }
    }

    /// Fork an independent CoW sandbox from the current state in O(1) (zero file copying).
    pub fn fork(&mut self) -> Self {
        let snap = self.snapshot();
        Self {
            base: snap.layer,
            overlay: BTreeMap::new(),
            delta_bytes: 0,
            max_delta_bytes: self.max_delta_bytes,
        }
    }

    /// Roll back this sandbox to an earlier `VfsSnapshot` in O(1).
    pub fn rollback(&mut self, snap: &VfsSnapshot) {
        self.base = snap.layer.clone();
        self.overlay.clear();
        self.delta_bytes = 0;
    }

    /// Create a directory at `path`.
    pub fn mkdir(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        if self.lookup_entry(&path).is_some() {
            return Err(VfsError::AlreadyExists);
        }
        self.overlay.insert(path, OverlayEntry::Dir);
        Ok(())
    }

    /// Write (create or replace) a file at `path`, enforcing `max_delta_bytes`.
    pub fn write_file(&mut self, cwd: &str, raw: &str, data: &[u8]) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        if matches!(self.lookup_entry(&path), Some(OverlayEntry::Dir)) {
            return Err(VfsError::IsDir);
        }
        let old_overlay_len = match self.overlay.get(&path) {
            Some(OverlayEntry::File(buf)) => buf.len(),
            _ => 0,
        };
        let new_delta = self
            .delta_bytes
            .saturating_sub(old_overlay_len)
            .saturating_add(data.len());
        if new_delta > self.max_delta_bytes {
            return Err(VfsError::QuotaExceeded);
        }
        self.delta_bytes = new_delta;
        self.overlay
            .insert(path, OverlayEntry::File(Arc::from(data)));
        Ok(())
    }

    /// Read a file (including built-in `/dev/null`, `/dev/zero`, `/proc/*` pseudo-files).
    pub fn read_file(&self, cwd: &str, raw: &str) -> Result<Arc<[u8]>, VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        match path.as_str() {
            "/dev/null" => return Ok(Arc::from(&[][..])),
            "/dev/zero" => return Ok(Arc::from(&[0u8; 64][..])),
            "/proc/cpuinfo" => {
                return Ok(Arc::from(
                    b"processor\t: 0\nvendor_id\t: rust-kernel\n".as_slice(),
                ));
            }
            "/proc/meminfo" => return Ok(Arc::from(b"MemTotal:       2097152 kB\n".as_slice())),
            "/proc/self/stat" => {
                return Ok(Arc::from(
                    b"1 (rust-kernel) R 0 1 1 0 -1 4194304 0 0 0 0 10 2 0 0 20 0 1 0 0 0 0\n"
                        .as_slice(),
                ));
            }
            "/sys/fs/cgroup/cpu.stat" => {
                return Ok(Arc::from(
                    b"usage_usec 1200\nuser_usec 1000\nsystem_usec 200\n".as_slice(),
                ));
            }
            _ => {}
        }
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(buf)) => Ok(Arc::clone(buf)),
            Some(OverlayEntry::Dir) => Err(VfsError::IsDir),
            Some(OverlayEntry::Whiteout) | None => Err(VfsError::NotFound),
        }
    }

    /// Remove a file at `path` (records a whiteout in the CoW overlay).
    pub fn unlink(&mut self, cwd: &str, raw: &str) -> Result<(), VfsError> {
        let path = Self::normalize_path(cwd, raw)?;
        match self.lookup_entry(&path) {
            Some(OverlayEntry::File(_)) => {
                if let Some(OverlayEntry::File(old)) = self.overlay.remove(&path) {
                    self.delta_bytes = self.delta_bytes.saturating_sub(old.len());
                }
                self.overlay.insert(path, OverlayEntry::Whiteout);
                Ok(())
            }
            Some(OverlayEntry::Dir) => Err(VfsError::IsDir),
            Some(OverlayEntry::Whiteout) | None => Err(VfsError::NotFound),
        }
    }

    /// Check if `path` exists as a directory.
    pub fn is_dir(&self, cwd: &str, raw: &str) -> bool {
        Self::normalize_path(cwd, raw)
            .ok()
            .is_some_and(|p| matches!(self.lookup_entry(&p), Some(OverlayEntry::Dir)))
    }

    pub fn delta_bytes(&self) -> usize {
        self.delta_bytes
    }

    /// Truncate or zero-extend a file to `new_len` bytes.
    pub fn truncate_file(&mut self, cwd: &str, raw: &str, new_len: usize) -> Result<(), VfsError> {
        let mut data = self.read_file(cwd, raw)?.to_vec();
        data.resize(new_len, 0);
        self.write_file(cwd, raw, &data)
    }

    /// Helper to list direct child names of a directory (useful for tests & `getdents64`).
    pub fn list_dir(&self, cwd: &str, raw: &str) -> Result<Vec<String>, VfsError> {
        let dir = Self::normalize_path(cwd, raw)?;
        if !matches!(self.lookup_entry(&dir), Some(OverlayEntry::Dir)) {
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
        for (k, v) in &self.overlay {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.is_empty() && !rest.contains('/') {
                    seen.entry(rest.to_string())
                        .or_insert(!matches!(v, OverlayEntry::Whiteout));
                }
            }
        }
        let mut cur = self.base.as_deref();
        while let Some(layer) = cur {
            for (k, v) in &layer.entries {
                if let Some(rest) = k.strip_prefix(&prefix) {
                    if !rest.is_empty() && !rest.contains('/') {
                        seen.entry(rest.to_string())
                            .or_insert(!matches!(v, OverlayEntry::Whiteout));
                    }
                }
            }
            cur = layer.parent.as_deref();
        }
        Ok(seen
            .into_iter()
            .filter_map(|(name, alive)| alive.then_some(name))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn quota_enforcement_blocks_oversized_writes() {
        let mut vfs = CowVfs::new(16);
        vfs.write_file("/tmp", "ok.txt", b"1234567890").unwrap();
        assert_eq!(
            vfs.write_file("/tmp", "too_big.txt", b"1234567890"),
            Err(VfsError::QuotaExceeded)
        );
    }
}
