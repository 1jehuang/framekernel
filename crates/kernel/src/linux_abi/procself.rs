//! Per-process procfs files (`/proc/self/*`, `/proc/<own pid>/*`) whose
//! content depends on the reading process: `stat`, `comm`, `maps`, and the
//! `fd/` directory (Linux `fs/proc/array.c`, `base.c`, `task_mmu.c`).

use super::{FileRef, ProcessContext, Vma};
use crate::filedata::FileData;
use crate::procmaps::{self, MapLine};
use crate::vfs::VfsError;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Which per-process file a normalized path names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum File {
    Stat,
    Comm,
    Maps,
    FdDir,
}

/// `/proc/self/<f>` or `/proc/<pid>/<f>` (the caller's own pid) → `f`.
pub(super) fn classify(p: &str, pid: i64) -> Option<File> {
    let rest = p.strip_prefix("/proc/")?;
    let (who, f) = rest.split_once('/')?;
    if who != "self" && who.parse::<i64>().ok() != Some(pid) {
        return None;
    }
    Some(match f.trim_end_matches('/') {
        "stat" => File::Stat,
        "comm" => File::Comm,
        "maps" => File::Maps,
        "fd" => File::FdDir,
        _ => return None,
    })
}

/// Linux `comm`: the prctl name, else the exe basename (`__set_task_comm`
/// at exec), at most TASK_COMM_LEN-1 = 15 bytes.
pub(super) fn comm(prctl_comm: &[u8; 16], exe: &str) -> String {
    let set = prctl_comm.iter().position(|&b| b == 0).unwrap_or(16);
    let raw: &[u8] = if set > 0 {
        &prctl_comm[..set]
    } else {
        let base = exe.rsplit('/').next().unwrap_or("");
        &base.as_bytes()[..base.len().min(15)]
    };
    String::from_utf8_lossy(raw).into_owned()
}

/// `/proc/<pid>/stat` (`do_task_stat`): 52 space-separated fields; the ones
/// rk does not track are 0 like an idle kernel thread's.
pub(super) fn render_stat(pid: i64, comm: &str, ppid: i64, threads: usize) -> String {
    let mut s = alloc::format!("{pid} ({comm}) R {ppid} {pid} {pid} 0 -1 4194304");
    // minflt..cstime (8), priority 20, nice 0, num_threads, itrealvalue 0.
    s.push_str(&alloc::format!(" 0 0 0 0 0 0 0 0 20 0 {threads} 0"));
    // starttime .. exit_code: fields 22..=52 (31 fields).
    for _ in 22..=52 {
        s.push_str(" 0");
    }
    s.push('\n');
    s
}

fn bytes(b: &[u8]) -> Result<FileRef, VfsError> {
    Ok(Arc::new(
        FileData::from_bytes(b).ok_or(VfsError::QuotaExceeded)?,
    ))
}

impl ProcessContext {
    /// Contents of a per-process proc file, or None if `norm` is not one.
    pub(super) fn proc_self_file(&self, norm: &str) -> Option<Result<FileRef, VfsError>> {
        let f = classify(norm, self.vpid)?;
        Some(match f {
            File::Stat => {
                let ppid = super::tasks::parent_pid_seen(self);
                let c = comm(&self.prctl.comm, &self.exe);
                bytes(
                    render_stat(self.vpid, &c, ppid, self.threads.threads.len().max(1)).as_bytes(),
                )
            }
            File::Comm => {
                let mut c = comm(&self.prctl.comm, &self.exe);
                c.push('\n');
                bytes(c.as_bytes())
            }
            File::Maps => bytes(self.render_maps().as_bytes()),
            File::FdDir => return None,
        })
    }

    /// Is `norm` this process's `/proc/.../fd` directory?
    pub(super) fn is_proc_fd_dir(&self, norm: &str) -> bool {
        classify(norm, self.vpid) == Some(File::FdDir)
    }

    /// Linux `st_mode` of a per-process proc entry (`proc_pid_base_stuff`):
    /// `fd` is `dr-x------`, `comm` `-rw-r--r--`, `stat`/`maps` `-r--r--r--`.
    pub(super) fn proc_self_mode(&self, norm: &str) -> Option<u32> {
        Some(match classify(norm, self.vpid)? {
            File::FdDir => 0o040500,
            File::Comm => 0o100644,
            File::Stat | File::Maps => 0o100444,
        })
    }

    /// Names in `/proc/self/fd`: the open descriptor numbers, ascending.
    pub(super) fn proc_fd_names(&self) -> Vec<String> {
        self.fds
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_some())
            .map(|(i, _)| alloc::format!("{i}"))
            .collect()
    }

    fn render_maps(&self) -> String {
        let mut v: Vec<&Vma> = self.vmas.iter().collect();
        v.sort_by_key(|m| m.start);
        let mut lines: Vec<MapLine<'_>> = v
            .iter()
            .map(|m| {
                map_line(
                    m.start,
                    m.end,
                    m.flags.0,
                    m.file_off,
                    m.file_path.as_deref(),
                )
            })
            .collect();
        // Linux names the brk area `[heap]` once it has grown, and always
        // lists the main thread's `[stack]` (here: the mapped initial pages).
        let rw = hal::paging::PageFlags::USER_RW.0;
        if self.brk_cur > super::USER_BRK_BASE {
            let end = self.brk_cur.next_multiple_of(hal::PAGE_SIZE);
            lines.push(MapLine {
                name: "[heap]",
                ..map_line(super::USER_BRK_BASE, end, rw, 0, None)
            });
        }
        let top = crate::elf::USER_STACK_TOP;
        let base = top - crate::elf::USER_STACK_PAGES * hal::PAGE_SIZE;
        lines.push(MapLine {
            name: "[stack]",
            ..map_line(base, top, rw, 0, None)
        });
        lines.sort_by_key(|l| l.start);
        procmaps::render_maps(&lines)
    }
}

fn map_line(start: u64, end: u64, f: u64, off: u64, path: Option<&str>) -> MapLine<'_> {
    use hal::paging::{FLAG_NO_EXECUTE, FLAG_PROT_NONE, FLAG_SHARED, FLAG_WRITABLE};
    let none = f & FLAG_PROT_NONE != 0;
    MapLine {
        start,
        end,
        read: !none,
        write: !none && f & FLAG_WRITABLE != 0,
        exec: !none && f & FLAG_NO_EXECUTE == 0,
        shared: f & FLAG_SHARED != 0,
        offset: if path.is_some() { off } else { 0 },
        dev_major: 0,
        dev_minor: if path.is_some() { 1 } else { 0 },
        inode: path.map_or(0, super::path_ino),
        name: path.unwrap_or(""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_self_and_own_pid_only() {
        assert_eq!(classify("/proc/self/stat", 7), Some(File::Stat));
        assert_eq!(classify("/proc/7/comm", 7), Some(File::Comm));
        assert_eq!(classify("/proc/self/fd", 7), Some(File::FdDir));
        assert_eq!(classify("/proc/self/maps", 7), Some(File::Maps));
        assert_eq!(classify("/proc/8/stat", 7), None);
        assert_eq!(classify("/proc/self/cgroup", 7), None);
        assert_eq!(classify("/proc/self/fd/3", 7), None);
        let p = ProcessContext::new(7, crate::vfs::CowVfs::new(4096));
        assert_eq!(p.proc_self_mode("/proc/self/fd"), Some(0o040500));
        assert_eq!(p.proc_self_mode("/proc/7/comm"), Some(0o100644));
        assert_eq!(p.proc_self_mode("/proc/self/maps"), Some(0o100444));
        assert_eq!(p.proc_self_mode("/proc/self/cgroup"), None);
        assert!(p.proc_self_file("/proc/self/comm").is_some());
    }

    #[test]
    fn comm_is_prctl_name_else_exe_basename() {
        let mut c = [0u8; 16];
        assert_eq!(
            comm(&c, "/usr/bin/a-very-long-program-name"),
            "a-very-long-pro"
        );
        c[..8].copy_from_slice(b"ltp-name");
        assert_eq!(comm(&c, "/bin/x"), "ltp-name");
    }

    /// Field count and positions match Linux `do_task_stat` (52 fields;
    /// pid 1st, state 3rd, ppid 4th, num_threads 20th).
    #[test]
    fn stat_has_52_linux_fields() {
        let s = render_stat(42, "sh", 7, 3);
        let after = s.rsplit_once(") ").unwrap().1.trim_end();
        let f: Vec<&str> = after.split(' ').collect();
        assert!(s.starts_with("42 (sh) R 7 "));
        assert_eq!(f.len() + 2, 52);
        assert_eq!(f[20 - 3], "3");
    }

    #[test]
    fn maps_line_flags() {
        use hal::paging::PageFlags;
        let l = map_line(0x1000, 0x3000, PageFlags::USER_RX.0, 0x2000, Some("/bin/x"));
        assert!(l.read && !l.write && l.exec && !l.shared && l.offset == 0x2000);
        let a = map_line(0x1000, 0x2000, PageFlags::USER_RW.0, 5, None);
        assert!(a.write && !a.exec && a.offset == 0 && a.inode == 0);
    }
}
