//! POSIX `fcntl` record locks (`F_GETLK`/`F_SETLK`/`F_SETLKW`), Linux
//! `fs/locks.c` semantics: locks are owned by a process, keyed by the file
//! (VFS namespace + path), never inherited across `fork`, dropped by any
//! `close` of the file by the owner and at exit. A process's own locks never
//! conflict with each other; a new lock replaces (splits or merges) the
//! owner's overlapping ranges. Ranges are half-open `[start, end)`; `end ==
//! u64::MAX` means "to EOF and beyond".

use alloc::string::String;
use alloc::vec::Vec;
use hal::mm::SpinLock;

pub const F_RDLCK: i16 = 0;
pub const F_WRLCK: i16 = 1;
pub const F_UNLCK: i16 = 2;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub ns: usize,
    pub path: String,
    pub pid: i64,
    pub write: bool,
    pub start: u64,
    pub end: u64,
}

#[derive(Default)]
pub struct Table {
    locks: Vec<Lock>,
}

impl Table {
    pub const fn new() -> Self {
        Self { locks: Vec::new() }
    }

    /// The first lock held by another process that blocks `write`/read
    /// access to `[start, end)`.
    pub fn conflict(
        &self,
        ns: usize,
        path: &str,
        pid: i64,
        write: bool,
        start: u64,
        end: u64,
    ) -> Option<&Lock> {
        self.locks.iter().find(|l| {
            l.ns == ns
                && l.path == path
                && l.pid != pid
                && (write || l.write)
                && l.start < end
                && start < l.end
        })
    }

    /// Apply `typ` over `[start, end)` for `pid` (caller already checked
    /// conflicts). `F_UNLCK` removes; others replace the owner's overlap.
    pub fn set(&mut self, ns: usize, path: &str, pid: i64, typ: i16, start: u64, end: u64) {
        let mut out = Vec::with_capacity(self.locks.len() + 2);
        for l in self.locks.drain(..) {
            let mine = l.ns == ns && l.path == path && l.pid == pid;
            if !mine || l.end <= start || end <= l.start {
                out.push(l);
                continue;
            }
            if l.start < start {
                out.push(Lock {
                    end: start,
                    ..l.clone()
                });
            }
            if end < l.end {
                out.push(Lock { start: end, ..l });
            }
        }
        if typ != F_UNLCK {
            let write = typ == F_WRLCK;
            let (mut s, mut e) = (start, end);
            // Merge adjacent same-type ranges (Linux coalesces them).
            out.retain(|l| {
                let adj = l.ns == ns
                    && l.path == path
                    && l.pid == pid
                    && l.write == write
                    && (l.end == s || l.start == e);
                if adj {
                    s = s.min(l.start);
                    e = e.max(l.end);
                }
                !adj
            });
            out.push(Lock {
                ns,
                path: String::from(path),
                pid,
                write,
                start: s,
                end: e,
            });
        }
        self.locks = out;
    }

    /// `close`: POSIX drops every lock `pid` holds on the file.
    pub fn release_file(&mut self, ns: usize, path: &str, pid: i64) {
        self.locks
            .retain(|l| !(l.ns == ns && l.path == path && l.pid == pid));
    }

    /// Exit: drop everything `pid` holds.
    pub fn release_pid(&mut self, pid: i64) {
        self.locks.retain(|l| l.pid != pid);
    }

    pub fn is_empty(&self) -> bool {
        self.locks.is_empty()
    }
}

pub static LOCKS: SpinLock<Table> = SpinLock::new(Table::new());

/// Exit hook: release every record lock held by `pid`.
pub fn release_pid(pid: i64) {
    let mut t = LOCKS.lock();
    if !t.is_empty() {
        t.release_pid(pid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_lock_blocks_other_process_only() {
        let mut t = Table::new();
        t.set(1, "/f", 10, F_WRLCK, 0, 10);
        assert!(t.conflict(1, "/f", 10, true, 0, 10).is_none());
        assert_eq!(t.conflict(1, "/f", 11, false, 5, 6).unwrap().pid, 10);
        assert!(t.conflict(1, "/f", 11, true, 10, 20).is_none());
        assert!(
            t.conflict(2, "/f", 11, true, 0, 10).is_none(),
            "other namespace"
        );
        assert!(t.conflict(1, "/g", 11, true, 0, 10).is_none());
    }

    #[test]
    fn read_locks_share() {
        let mut t = Table::new();
        t.set(1, "/f", 10, F_RDLCK, 0, u64::MAX);
        assert!(t.conflict(1, "/f", 11, false, 0, 5).is_none());
        assert!(t.conflict(1, "/f", 11, true, 100, 200).is_some());
    }

    #[test]
    fn unlock_splits_and_relock_merges() {
        let mut t = Table::new();
        t.set(1, "/f", 10, F_WRLCK, 0, 10);
        t.set(1, "/f", 10, F_UNLCK, 3, 6);
        assert!(t.conflict(1, "/f", 11, true, 3, 6).is_none());
        assert!(t.conflict(1, "/f", 11, true, 2, 3).is_some());
        assert!(t.conflict(1, "/f", 11, true, 6, 7).is_some());
        t.set(1, "/f", 10, F_WRLCK, 3, 6);
        assert_eq!(t.locks.len(), 1);
        assert_eq!((t.locks[0].start, t.locks[0].end), (0, 10));
        // Downgrade part of it to a read lock.
        t.set(1, "/f", 10, F_RDLCK, 0, 5);
        assert!(t.conflict(1, "/f", 11, false, 0, 5).is_none());
        assert!(t.conflict(1, "/f", 11, false, 5, 6).is_some());
    }

    #[test]
    fn close_and_exit_release() {
        let mut t = Table::new();
        t.set(1, "/f", 10, F_WRLCK, 0, 10);
        t.set(1, "/g", 10, F_WRLCK, 0, 10);
        t.release_file(1, "/f", 10);
        assert!(t.conflict(1, "/f", 11, true, 0, 10).is_none());
        assert!(t.conflict(1, "/g", 11, true, 0, 10).is_some());
        t.release_pid(10);
        assert!(t.is_empty());
    }
}
