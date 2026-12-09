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
    Statm,
    Status,
}

/// `/proc/self/<f>` or `/proc/<vpid>/<f>` (the caller's own pid in its
/// pid namespace) → `f`; access through the Verus gate
/// `proc_target::may_open`, so no other process's entry is ever named.
pub(super) fn classify(p: &str, vpid: i64) -> Option<File> {
    let f = crate::proc_target::own_entry(p, vpid)?;
    Some(match f.trim_end_matches('/') {
        "stat" => File::Stat,
        "comm" => File::Comm,
        "maps" => File::Maps,
        "fd" => File::FdDir,
        "statm" => File::Statm,
        "status" => File::Status,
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

/// `/proc/<pid>/statm` (`proc_pid_statm`): size resident shared text lib
/// data dt, in pages. rk shares no file pages per process it can attribute,
/// so shared/text are 0 and data is the whole (all private) size.
pub(super) fn render_statm(size: u64, rss: u64) -> String {
    alloc::format!("{size} {rss} 0 0 0 {size} 0\n")
}

pub(super) struct StatusInfo<'a> {
    pub comm: &'a str,
    pub pid: i64,
    pub ppid: i64,
    pub uid: u32,
    pub gid: u32,
    pub threads: usize,
    pub size_pages: u64,
    pub rss_pages: u64,
    pub sig_blocked: u64,
}

/// `/proc/<pid>/status` (`proc_pid_status`), the keys and layout Linux
/// prints; values rk does not track are their idle defaults.
pub(super) fn render_status(i: &StatusInfo<'_>) -> String {
    let kb = |p: u64| p * (hal::PAGE_SIZE as u64 / 1024);
    let (pid, ppid, u, g) = (i.pid, i.ppid, i.uid, i.gid);
    let (size, rss) = (kb(i.size_pages), kb(i.rss_pages));
    let mut s = alloc::format!(
        "Name:\t{}\nUmask:\t0022\nState:\tR (running)\nTgid:\t{pid}\nNgid:\t0\n\
         Pid:\t{pid}\nPPid:\t{ppid}\nTracerPid:\t0\nUid:\t{u}\t{u}\t{u}\t{u}\n\
         Gid:\t{g}\t{g}\t{g}\t{g}\nFDSize:\t64\nGroups:\t\nNStgid:\t{pid}\n\
         NSpid:\t{pid}\nNSpgid:\t{pid}\nNSsid:\t{pid}\n",
        i.comm
    );
    s.push_str(&alloc::format!(
        "VmPeak:\t{size:8} kB\nVmSize:\t{size:8} kB\nVmLck:\t       0 kB\n\
         VmPin:\t       0 kB\nVmHWM:\t{rss:8} kB\nVmRSS:\t{rss:8} kB\n\
         RssAnon:\t{rss:8} kB\nRssFile:\t       0 kB\nRssShmem:\t       0 kB\n\
         VmData:\t{size:8} kB\nVmStk:\t     132 kB\nVmExe:\t       0 kB\n\
         VmLib:\t       0 kB\nVmPTE:\t       0 kB\nVmSwap:\t       0 kB\n"
    ));
    s.push_str(&alloc::format!(
        "Threads:\t{}\nSigQ:\t0/31616\nSigPnd:\t0000000000000000\n\
         ShdPnd:\t0000000000000000\nSigBlk:\t{:016x}\nSigIgn:\t0000000000000000\n\
         SigCgt:\t0000000000000000\nCapInh:\t0000000000000000\n\
         CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
         CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n\
         Seccomp:\t0\nCpus_allowed:\t1\nCpus_allowed_list:\t0\n\
         Mems_allowed:\t1\nMems_allowed_list:\t0\n\
         voluntary_ctxt_switches:\t0\nnonvoluntary_ctxt_switches:\t0\n",
        i.threads,
        i.sig_blocked
    ));
    s
}

fn bytes(b: &[u8]) -> Result<FileRef, VfsError> {
    Ok(Arc::new(
        FileData::from_bytes(b).ok_or(VfsError::QuotaExceeded)?,
    ))
}

impl ProcessContext {
    pub(super) fn open_proc_dir(
        &mut self,
        root: &crate::vfs::DirectoryPin,
        tail: &str,
        flags: u64,
    ) -> Option<Result<usize, i64>> {
        let (who, ns) = tail
            .strip_suffix("/ns")
            .map_or((tail, false), |who| (who, true));
        let parsed = crate::proc_target::parse_who(who);
        if parsed == crate::proc_target::Who::Bad || !self.vfs.proc_child_visible(root, tail) {
            return None;
        }
        // proc numeric directory names are canonical. `thread-self` follows a
        // distinct /proc/<tgid>/task/<tid> inode, which we do not model here.
        if who.starts_with('0') || who == "thread-self" {
            return Some(Err(-super::ENOENT));
        }
        let pid = if crate::proc_target::may_open(parsed, self.vpid) {
            self.pid
        } else if ns && let crate::proc_target::Who::Pid(n) = parsed {
            let Some(pid) = super::tasks::direct_child_seen(self, n) else {
                return Some(Err(-super::ENOENT));
            };
            pid
        } else {
            return Some(Err(-super::ENOENT));
        };
        if !ns && parsed == crate::proc_target::Who::SelfLink && flags & super::O_NOFOLLOW != 0 {
            return None;
        }
        let desc = super::PathDescriptor {
            object: super::PathObject::ProcDirectory {
                pid,
                ns,
                root: root.clone(),
                ino: (match parsed {
                    crate::proc_target::Who::Pid(n) => n,
                    _ => self.vpid,
                } as u64)
                    << 1
                    | u64::from(ns),
            },
            mode: if ns { 0o040511 } else { 0o040555 },
            flags: flags & (super::O_PATH | super::O_DIRECTORY_FLAG | super::O_NOFOLLOW),
        };
        Some(
            self.alloc_fd(super::FdEntry::Path(Arc::new(desc)))
                .map(|fd| {
                    self.set_cloexec(fd, flags & super::O_CLOEXEC != 0);
                    fd
                }),
        )
    }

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
            File::Statm => {
                let (size, rss) = self.vm_pages();
                bytes(render_statm(size, rss).as_bytes())
            }
            File::Status => {
                let (size, rss) = self.vm_pages();
                let (uid, gid) = self.vfs.ids();
                bytes(
                    render_status(&StatusInfo {
                        comm: &comm(&self.prctl.comm, &self.exe),
                        pid: self.vpid,
                        ppid: super::tasks::parent_pid_seen(self),
                        uid,
                        gid,
                        threads: self.threads.threads.len().max(1),
                        size_pages: size,
                        rss_pages: rss,
                        sig_blocked: self.sig_blocked,
                    })
                    .as_bytes(),
                )
            }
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
            File::Stat | File::Maps | File::Statm | File::Status => 0o100444,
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

    /// `(VmSize, VmRSS)` in pages: VMAs and the brk heap count whole; pages
    /// present outside them (ELF image, stack) count once. One walk over
    /// present leaves, O(resident) (rustc reads `statm` for -Z time-passes).
    fn vm_pages(&self) -> (u64, u64) {
        let pg = hal::PAGE_SIZE as u64;
        let mm = self.mm();
        let heap = super::USER_BRK_BASE..mm.brk_cur.max(super::USER_BRK_BASE);
        let mut size: u64 = mm.vmas.iter().map(|v| (v.end - v.start) / pg).sum();
        size += (heap.end - heap.start).div_ceil(pg);
        let mut rss = 0u64;
        let _ = hal::paging::for_each_user_page(&mut |va, f| {
            if f.0 & hal::paging::FLAG_PRESENT == 0 {
                return;
            }
            rss += 1;
            if !heap.contains(&va) && !mm.vmas.iter().any(|v| v.start <= va && va < v.end) {
                size += 1;
            }
        });
        (size.max(rss), rss)
    }

    fn render_maps(&self) -> String {
        let mm = self.mm();
        let mut v: Vec<&Vma> = mm.vmas.iter().collect();
        v.sort_by_key(|m| m.start);
        let mut lines: Vec<MapLine<'_>> = v
            .iter()
            .map(|m| {
                let path = m.file_path.as_deref();
                MapLine {
                    // Same identity as stat: survives rename, shared by links.
                    inode: path.map_or(0, |p| self.vfs.ino(p)),
                    ..map_line(m.start, m.end, m.flags.0, m.file_off, path)
                }
            })
            .collect();
        // Linux names the brk area `[heap]` once it has grown, and always
        // lists the main thread's `[stack]` (here: the mapped initial pages).
        let rw = hal::paging::PageFlags::USER_RW.0;
        if mm.brk_cur > super::USER_BRK_BASE {
            let end = mm.brk_cur.next_multiple_of(hal::PAGE_SIZE);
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
        inode: path.map_or(0, crate::vfs::path_ino),
        name: path.unwrap_or(""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(pid: i64, vpid: i64, secret: &str) -> ProcessContext {
        let mut p = ProcessContext::new(pid, crate::vfs::CowVfs::new(1 << 20));
        p.vpid = vpid;
        p.exe = alloc::format!("/bin/{secret}");
        p.prctl.comm = [0; 16];
        p.prctl.comm[..secret.len().min(15)]
            .copy_from_slice(&secret.as_bytes()[..secret.len().min(15)]);
        p
    }

    fn observe(r: &ProcessContext, path: &str) -> (Option<Vec<u8>>, Option<u32>, Option<String>) {
        let data = r.file_data("/", path).ok().map(|d| {
            let mut b = alloc::vec![0u8; d.len()];
            d.read_at(0, &mut b);
            b
        });
        (data, r.proc_self_mode(path), r.proc_fd_target(path))
    }

    #[test]
    fn directory_fd_display_is_not_a_mount_operand_or_cached_fd_name() {
        let mut p = tenant(10, 1, "reader");
        let flags = super::super::O_PATH | super::super::O_DIRECTORY_FLAG;
        p.vfs.mkdir("/tmp", "one").unwrap();
        p.vfs.mkdir("/tmp", "two").unwrap();
        let fd = p.open_path("/tmp/one", flags).unwrap();
        let link = alloc::format!("/proc/1/fd/{fd}");
        assert_eq!(
            p.own_path_fd_display(-100, &link).as_deref(),
            Some("/tmp/one")
        );
        assert!(p.proc_fd_target(&link).is_none());
        p.close_fd(fd).unwrap();
        assert!(p.own_path_fd_display(-100, &link).is_none());
        assert_eq!(p.open_path("/tmp/two", flags).unwrap(), fd);
        assert_eq!(
            p.own_path_fd_display(-100, &link).as_deref(),
            Some("/tmp/two")
        );
        assert!(p.proc_fd_target(&link).is_none());
    }

    /// Two tenants, including colliding namespace pids: everything tenant
    /// B observes under `/proc/<any>/...` is the same whatever tenant A's
    /// comm/exe/argv secret is, never contains it, and other pids (global
    /// or namespace) name nothing. environ/cmdline/auxv/mem name nothing.
    #[test]
    fn proc_pid_files_never_cross_processes() {
        let files = [
            "stat",
            "status",
            "comm",
            "maps",
            "statm",
            "fd",
            "fd/0",
            "fd/3",
            "environ",
            "cmdline",
            "auxv",
            "mem",
            "exe",
            "cwd",
            "root",
            "mountinfo",
        ];
        for (a_pid, a_vpid, b_pid, b_vpid) in [(10, 10, 20, 20), (10, 1, 20, 1), (10, 3, 20, 10)] {
            let mut b = tenant(b_pid, b_vpid, "bee");
            b.vfs.write_file("/", "/f", b"x").unwrap();
            let fd = b
                .alloc_fd(super::super::FdEntry::File {
                    path: String::from("/f"),
                    offset: super::super::FileOff::new(0),
                    writable: false,
                })
                .unwrap();
            assert_eq!(
                b.proc_fd_target(&alloc::format!("/proc/{b_vpid}/fd/{fd}"))
                    .as_deref(),
                Some("/f")
            );
            let views: Vec<_> = ["SECRETAAAA1", "SECRETZZZZ2"]
                .iter()
                .map(|sec| {
                    let a = tenant(a_pid, a_vpid, sec);
                    let mut seen = Vec::new();
                    for who in ["self", "thread-self", "1", "3", "10", "20", "99"] {
                        for f in files {
                            let path = alloc::format!("/proc/{who}/{f}");
                            let o = observe(&b, &path);
                            let own =
                                who == "self" || who == "thread-self" || who.parse() == Ok(b_vpid);
                            if !own {
                                assert_eq!(
                                    o,
                                    (None, None, None),
                                    "{path}: other pid named something"
                                );
                            }
                            if matches!(f, "environ" | "cmdline" | "auxv" | "mem") {
                                assert_eq!(o.0, None, "{path}");
                            }
                            let txt = alloc::format!("{o:?}");
                            assert!(!txt.contains("SECRET"), "{path}: {txt}");
                            seen.push(o);
                        }
                    }
                    drop(a);
                    seen
                })
                .collect();
            assert_eq!(views[0], views[1], "B's view depends on A's secrets");
        }
    }

    #[test]
    fn bwrap_proc_path_handles_are_scoped() {
        use super::super::{EBADF, ENOENT, O_CLOEXEC, O_PATH};
        let mut p = ProcessContext::new(7, crate::vfs::CowVfs::new(8192));
        p.vfs.unshare_user();
        let procfd = p.open_path("/proc", O_PATH).unwrap() as i64;
        let own = p.open_at_raw(procfd, "self", O_PATH, 0).unwrap();
        assert_eq!(p.read_fd(own, &mut [0]), Err(-EBADF));
        let fd = p
            .open_at_raw(own as i64, "uid_map", 2 | O_CLOEXEC, 0)
            .unwrap();
        assert_eq!(p.write_fd(fd, b"0 0 1\n"), Ok(6));
        assert!(p.open_at_raw(procfd, "7/ns", O_PATH, 0).is_ok());
        assert_eq!(p.open_at_raw(procfd, "8/ns", O_PATH, 0), Err(-ENOENT));
        assert_eq!(p.open_at_raw(procfd, "8", O_PATH, 0), Err(-ENOENT));
        assert_eq!(
            p.open_at_raw(own as i64, "../8/uid_map", 2, 0),
            Err(-ENOENT)
        );
        p.pid = 8; // Like an inherited fd in a different process.
        assert_eq!(p.open_at_raw(own as i64, "uid_map", 2, 0), Err(-ENOENT));
    }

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
    fn statm_and_status_layout_match_linux() {
        assert_eq!(classify("/proc/self/statm", 7), Some(File::Statm));
        assert_eq!(classify("/proc/7/status", 7), Some(File::Status));
        assert_eq!(render_statm(300, 120), "300 120 0 0 0 300 0\n");
        let t = render_status(&StatusInfo {
            comm: "cargo",
            pid: 7,
            ppid: 1,
            uid: 1000,
            gid: 100,
            threads: 3,
            size_pages: 256,
            rss_pages: 10,
            sig_blocked: 1 << 16,
        });
        assert!(t.starts_with("Name:\tcargo\nUmask:\t0022\nState:\tR (running)\nTgid:\t7\n"));
        for want in [
            "\nPid:\t7\n",
            "\nPPid:\t1\n",
            "\nUid:\t1000\t1000\t1000\t1000\n",
            "\nVmSize:\t    1024 kB\n",
            "\nVmRSS:\t      40 kB\n",
            "\nThreads:\t3\n",
            "\nSigBlk:\t0000000000010000\n",
            "\nCpus_allowed_list:\t0\n",
        ] {
            assert!(t.contains(want), "{want:?} in {t}");
        }
        assert!(t.ends_with("nonvoluntary_ctxt_switches:\t0\n"));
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
