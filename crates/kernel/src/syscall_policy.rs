//! Explicit Linux x86_64 syscall scope policy (`#![forbid(unsafe_code)]`).
//!
//! This module is the single source of truth for which syscalls `rust-kernel`
//! implements and which it must never implement. Every syscall number falls in
//! exactly one bucket:
//!
//! * [`SUPPORTED`]: dispatched by `linux_abi::ProcessContext::dispatch`. Each entry
//!   is either a **modern** call or a **legacy** call kept only because unmodified
//!   glibc/musl/Go/Node binaries still issue it. Legacy entries name the modern
//!   call they must route to, so there is one implementation per operation.
//!   Entries also record whether the handler is real or a **stub** (returns
//!   success without full semantics), so stubs stay visible debt.
//! * [`DENIED_SYSCALLS`]: high-risk / host-control calls rejected before dispatch.
//!   Must never be implemented.
//! * [`OBSOLETE_SYSCALLS`]: removed from Linux, never meaningful on x86_64, or
//!   superseded so completely that no supported binary issues them. Must never be
//!   implemented.
//! * [`PLANNED_SYSCALLS`]: in scope but not implemented yet (return `-ENOSYS`).
//! * Everything else: unimplemented, returns `-ENOSYS`.
//!
//! The tests below dispatch every syscall number through the real dispatcher and
//! fail if the code and this table disagree, so implementing a denied call or
//! adding an unclassified handler breaks the build. See `docs/SYSCALL_POLICY.md`.

/// Security & scope classification for every Linux x86_64 syscall number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallClass {
    /// Allowed to reach `linux_abi::dispatch`.
    Allowed,
    /// Forbidden by multi-tenant security policy (returns `-ENOSYS`).
    /// Must NEVER be implemented in `linux_abi::dispatch`.
    DeniedSecurityPolicy,
    /// Obsolete / removed / x86_64-meaningless (returns `-ENOSYS`). Must NEVER be implemented.
    DeniedObsolete,
}

/// Which ABI generation a supported syscall belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    /// Preferred modern interface.
    Modern,
    /// Legacy variant kept for unmodified binaries. Must route to the named
    /// modern syscall's implementation rather than duplicate it.
    Legacy { modern: &'static str },
}

/// How complete the handler is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Real Linux semantics for the supported workloads.
    Real,
    /// Returns success or a fixed value without full semantics. Tracked debt.
    Stub,
}

/// One supported syscall.
#[derive(Clone, Copy, Debug)]
pub struct Supported {
    pub nr: u64,
    pub name: &'static str,
    pub abi: Abi,
    pub status: Status,
}

const fn m(nr: u64, name: &'static str) -> Supported {
    Supported {
        nr,
        name,
        abi: Abi::Modern,
        status: Status::Real,
    }
}
const fn ms(nr: u64, name: &'static str) -> Supported {
    Supported {
        nr,
        name,
        abi: Abi::Modern,
        status: Status::Stub,
    }
}
const fn l(nr: u64, name: &'static str, modern: &'static str) -> Supported {
    Supported {
        nr,
        name,
        abi: Abi::Legacy { modern },
        status: Status::Real,
    }
}
const fn ls(nr: u64, name: &'static str, modern: &'static str) -> Supported {
    Supported {
        nr,
        name,
        abi: Abi::Legacy { modern },
        status: Status::Stub,
    }
}

/// Every syscall `linux_abi::dispatch` handles. Keep sorted by number.
pub const SUPPORTED: &[Supported] = &[
    m(0, "read"),
    m(1, "write"),
    l(2, "open", "openat"),
    m(3, "close"),
    l(4, "stat", "newfstatat"),
    m(5, "fstat"),
    l(6, "lstat", "newfstatat"),
    l(7, "poll", "ppoll"),
    m(8, "lseek"),
    m(9, "mmap"),
    m(10, "mprotect"),
    m(11, "munmap"),
    m(12, "brk"),
    m(13, "rt_sigaction"),
    m(14, "rt_sigprocmask"),
    m(15, "rt_sigreturn"),
    m(16, "ioctl"),
    m(17, "pread64"),
    m(18, "pwrite64"),
    m(19, "readv"),
    m(20, "writev"),
    l(21, "access", "faccessat2"),
    l(22, "pipe", "pipe2"),
    ls(23, "select", "pselect6"),
    ms(24, "sched_yield"),
    ms(25, "mremap"),
    m(26, "msync"),
    m(28, "madvise"),
    m(32, "dup"),
    l(33, "dup2", "dup3"),
    ms(35, "nanosleep"),
    m(36, "getitimer"),
    m(37, "alarm"),
    m(38, "setitimer"),
    m(39, "getpid"),
    m(40, "sendfile"),
    m(41, "socket"),
    m(42, "connect"),
    ls(43, "accept", "accept4"),
    m(44, "sendto"),
    m(45, "recvfrom"),
    m(46, "sendmsg"),
    m(47, "recvmsg"),
    ms(48, "shutdown"),
    ms(49, "bind"),
    ms(50, "listen"),
    ms(51, "getsockname"),
    ms(52, "getpeername"),
    m(53, "socketpair"),
    ms(54, "setsockopt"),
    ms(55, "getsockopt"),
    m(56, "clone"),
    l(57, "fork", "clone"),
    l(58, "vfork", "clone"),
    m(59, "execve"),
    m(60, "exit"),
    m(61, "wait4"),
    ms(62, "kill"),
    m(63, "uname"),
    m(72, "fcntl"),
    ms(73, "flock"),
    m(74, "fsync"),
    m(75, "fdatasync"),
    l(76, "truncate", "ftruncate"),
    m(77, "ftruncate"),
    m(79, "getcwd"),
    m(80, "chdir"),
    m(81, "fchdir"),
    l(82, "rename", "renameat2"),
    l(83, "mkdir", "mkdirat"),
    l(84, "rmdir", "unlinkat"),
    ls(86, "link", "linkat"),
    l(87, "unlink", "unlinkat"),
    l(88, "symlink", "symlinkat"),
    l(89, "readlink", "readlinkat"),
    l(90, "chmod", "fchmodat"),
    m(91, "fchmod"),
    ls(92, "chown", "fchownat"),
    ms(93, "fchown"),
    ms(95, "umask"),
    l(96, "gettimeofday", "clock_gettime"),
    l(97, "getrlimit", "prlimit64"),
    ms(98, "getrusage"),
    ms(99, "sysinfo"),
    m(102, "getuid"),
    m(104, "getgid"),
    m(107, "geteuid"),
    m(108, "getegid"),
    ms(109, "setpgid"),
    ms(110, "getppid"),
    l(111, "getpgrp", "getpgid"),
    ms(112, "setsid"),
    ms(121, "getpgid"),
    ms(124, "getsid"),
    // Capability sets (`crate::caps`), Linux cap_capset subset rules.
    m(125, "capget"),
    m(126, "capset"),
    m(127, "rt_sigpending"),
    m(129, "rt_sigqueueinfo"),
    m(130, "rt_sigsuspend"),
    ms(131, "sigaltstack"),
    m(137, "statfs"),
    m(138, "fstatfs"),
    // Mount family (P1.2, `crate::mounts`): only in a tenant-private mount
    // ns from `unshare(CLONE_NEWNS)` (EPERM otherwise), over the tenant's own
    // CoW overlay; never a host mount table (bwrap canonical workspaces).
    m(155, "pivot_root"),
    ms(157, "prctl"),
    m(158, "arch_prctl"),
    ls(160, "setrlimit", "prlimit64"),
    m(165, "mount"),
    m(166, "umount2"),
    m(186, "gettid"),
    ms(200, "tkill"),
    l(201, "time", "clock_gettime"),
    m(202, "futex"),
    m(204, "sched_getaffinity"),
    m(213, "epoll_create"),
    m(217, "getdents64"),
    m(218, "set_tid_address"),
    m(228, "clock_gettime"),
    m(229, "clock_getres"),
    ms(230, "clock_nanosleep"),
    m(231, "exit_group"),
    l(232, "epoll_wait", "epoll_pwait2"),
    m(233, "epoll_ctl"),
    ms(234, "tgkill"),
    m(247, "waitid"),
    m(257, "openat"),
    m(258, "mkdirat"),
    m(262, "newfstatat"),
    m(263, "unlinkat"),
    l(264, "renameat", "renameat2"),
    ms(265, "linkat"),
    m(266, "symlinkat"),
    m(267, "readlinkat"),
    m(268, "fchmodat"),
    l(269, "faccessat", "faccessat2"),
    ms(270, "pselect6"),
    ms(271, "ppoll"),
    m(272, "unshare"),
    ms(273, "set_robust_list"),
    m(275, "splice"),
    m(277, "sync_file_range"),
    ms(280, "utimensat"),
    m(281, "epoll_pwait"),
    l(282, "signalfd", "signalfd4"),
    m(284, "eventfd"),
    ms(288, "accept4"),
    m(289, "signalfd4"),
    m(290, "eventfd2"),
    m(291, "epoll_create1"),
    m(292, "dup3"),
    m(293, "pipe2"),
    m(295, "preadv"),
    m(296, "pwritev"),
    m(302, "prlimit64"),
    m(306, "syncfs"),
    m(307, "sendmmsg"),
    m(316, "renameat2"),
    m(318, "getrandom"),
    m(326, "copy_file_range"),
    m(327, "preadv2"),
    m(328, "pwritev2"),
    m(332, "statx"),
    ms(334, "rseq"),
    m(436, "close_range"),
    m(437, "openat2"),
    m(439, "faccessat2"),
    m(442, "mount_setattr"),
    m(452, "fchmodat2"),
];

/// Supported syscalls whose primary path is intercepted by `linux_abi::handle_syscall`
/// before `ProcessContext::dispatch` (process creation needs the global scheduler).
/// `dispatch` alone returns `-ENOSYS` for them, so the dispatch sweep skips them.
pub const INTERCEPTED_BEFORE_DISPATCH: &[u64] = &[15, 36, 37, 38, 57, 58];

/// High-risk / host-control Linux x86_64 syscalls that MUST remain denied.
pub const DENIED_SYSCALLS: &[u64] = &[
    101, // ptrace (cross-process inspection / container escape vector)
    103, // syslog (host kernel log)
    153, // vhangup
    154, // modify_ldt (x86 legacy segment table)
    159, // adjtimex (host clock discipline)
    163, // acct (host process accounting)
    164, // settimeofday (host clock)
    167, // swapon
    168, // swapoff
    169, // reboot
    172, // iopl (direct Ring 3 port I/O)
    173, // ioperm
    175, // init_module
    176, // delete_module
    179, // quotactl (host quotas; tenant quotas are kernel-enforced)
    227, // clock_settime (host clock)
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl (kernel keyring)
    298, // perf_event_open (PMU side-channel amplifier)
    304, // open_by_handle_at (bypasses path-based root containment, "shocker" escape)
    305, // clock_adjtime (host clock)
    310, // process_vm_readv
    311, // process_vm_writev
    313, // finit_module
    320, // kexec_file_load
    321, // bpf (eBPF JIT / verifier attack surface)
    323, // userfaultfd (timing/race/side-channel amplifier)
    425, // io_uring_setup (async ring state-machine CVE surface)
    426, // io_uring_enter
    427, // io_uring_register
];

/// Removed from Linux, x86_64-meaningless, or fully superseded. MUST remain unimplemented.
pub const OBSOLETE_SYSCALLS: &[u64] = &[
    134, // uselib (a.out)
    136, // ustat (use statfs)
    139, // sysfs (use /proc/filesystems)
    156, // _sysctl (removed in Linux 5.5)
    174, // create_module (removed in 2.6)
    177, // get_kernel_syms (removed)
    178, // query_module (removed)
    180, // nfsservctl (removed in 3.1)
    181, // getpmsg (never implemented)
    182, // putpmsg (never implemented)
    183, // afs_syscall (never implemented)
    184, // tuxcall (never implemented)
    185, // security (never implemented)
    205, // set_thread_area (i386 TLS; x86_64 uses arch_prctl)
    211, // get_thread_area
    212, // lookup_dcookie (removed in 6.8)
    214, // epoll_ctl_old (never implemented)
    215, // epoll_wait_old (never implemented)
    216, // remap_file_pages (deprecated, emulated)
    236, // vserver (never implemented)
];

/// In scope for the target workloads but not implemented yet (return `-ENOSYS`).
///
pub const PLANNED_SYSCALLS: &[(u64, &str)] = &[
    (260, "fchownat"),
    (283, "timerfd_create"),
    (286, "timerfd_settime"),
    (294, "inotify_init1"),
    (308, "setns"),
    (435, "clone3"),
    (441, "epoll_pwait2"),
];

/// Classify a Linux x86_64 syscall number against the kernel's security policy.
#[inline]
pub fn classify(nr: u64) -> SyscallClass {
    if DENIED_SYSCALLS.contains(&nr) {
        SyscallClass::DeniedSecurityPolicy
    } else if OBSOLETE_SYSCALLS.contains(&nr) {
        SyscallClass::DeniedObsolete
    } else {
        SyscallClass::Allowed
    }
}

/// True if `nr` must be rejected before dispatch.
#[inline]
pub fn is_denied(nr: u64) -> bool {
    classify(nr) != SyscallClass::Allowed
}

/// Look up a supported syscall by number.
pub fn supported(nr: u64) -> Option<&'static Supported> {
    SUPPORTED.iter().find(|s| s.nr == nr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux_abi::ProcessContext;
    use crate::vfs::CowVfs;
    use alloc::vec::Vec;
    use hal::syscall::{SyscallAction, SyscallArgs};

    const ENOSYS: i64 = 38;
    /// Highest x86_64 syscall number we sweep (Linux 6.x tops out in the 460s).
    const MAX_NR: u64 = 512;

    fn dispatch(nr: u64) -> SyscallAction {
        // Zero arguments, except where zero selects a mode handled elsewhere.
        let (a1, a2) = match nr {
            // clone(CLONE_THREAD, stack): process clone is intercepted in handle_syscall.
            56 => (0x0001_0000, 0x7000_0000),
            // *at calls: dirfd = AT_FDCWD.
            257..=269 | 316 | 332 | 439 => (-100i64 as u64, 0),
            _ => (0, 0),
        };
        let mut p = ProcessContext::new(4242, CowVfs::new(4096));
        p.dispatch(SyscallArgs {
            nr,
            a1,
            a2,
            a3: 0,
            a4: 0,
            a5: 0,
            a6: 0,
        })
    }

    fn returns_enosys(nr: u64) -> bool {
        matches!(dispatch(nr), SyscallAction::Return(r) if r == -ENOSYS)
    }

    fn all_known() -> Vec<u64> {
        let mut v: Vec<u64> = SUPPORTED.iter().map(|s| s.nr).collect();
        v.extend_from_slice(DENIED_SYSCALLS);
        v.extend_from_slice(OBSOLETE_SYSCALLS);
        v.extend(PLANNED_SYSCALLS.iter().map(|p| p.0));
        v
    }

    #[test]
    fn every_syscall_is_in_at_most_one_bucket() {
        let mut v = all_known();
        let n = v.len();
        v.sort_unstable();
        v.dedup();
        assert_eq!(v.len(), n, "a syscall number appears in two policy buckets");
        assert!(v.iter().all(|&nr| nr < MAX_NR));
    }

    #[test]
    fn supported_table_is_sorted_with_unique_names() {
        for w in SUPPORTED.windows(2) {
            assert!(w[0].nr < w[1].nr, "SUPPORTED not sorted at {}", w[1].name);
        }
        let mut names: Vec<&str> = SUPPORTED.iter().map(|s| s.name).collect();
        names.extend(PLANNED_SYSCALLS.iter().map(|p| p.1));
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "duplicate syscall name");
    }

    #[test]
    fn denied_and_obsolete_syscalls_never_reach_dispatch() {
        for &nr in DENIED_SYSCALLS.iter().chain(OBSOLETE_SYSCALLS) {
            assert!(is_denied(nr), "syscall {nr} must be classified denied");
            assert!(
                returns_enosys(nr),
                "syscall {nr} is denied/obsolete but dispatch did not return -ENOSYS"
            );
        }
    }

    #[test]
    fn supported_syscalls_are_allowed_and_dispatched() {
        let mut missing = Vec::new();
        for s in SUPPORTED {
            assert_eq!(classify(s.nr), SyscallClass::Allowed, "{} denied", s.name);
            if !INTERCEPTED_BEFORE_DISPATCH.contains(&s.nr) && returns_enosys(s.nr) {
                missing.push((s.nr, s.name));
            }
        }
        assert!(
            missing.is_empty(),
            "listed in SUPPORTED but dispatch returns -ENOSYS: {missing:?}"
        );
    }

    /// P1 process authority: syscalls that address another process's
    /// memory or registers, or that open a pid as an fd, have no
    /// same-tenant check in this kernel, so they must stay unreachable.
    /// (kill/tkill/tgkill/wait go through `ownership::may_reach`.)
    #[test]
    fn cross_process_object_syscalls_stay_denied() {
        // ptrace, process_vm_readv/writev, pidfd_open, pidfd_send_signal,
        // pidfd_getfd, kcmp, open_by_handle_at
        for nr in [101u64, 310, 311, 434, 424, 438, 312, 304] {
            assert!(supported(nr).is_none(), "{nr} must not be supported");
            assert!(returns_enosys(nr), "{nr} reached dispatch");
        }
        for nr in [101u64, 310, 311, 304] {
            assert!(is_denied(nr), "{nr} must be policy-denied");
        }
    }

    #[test]
    fn unlisted_syscalls_return_enosys() {
        // Catches handlers added to dispatch without being classified here.
        let unlisted: Vec<u64> = (0..MAX_NR)
            .filter(|&nr| supported(nr).is_none() && !returns_enosys(nr))
            .collect();
        assert!(
            unlisted.is_empty(),
            "handled by dispatch but not listed in syscall_policy::SUPPORTED: {unlisted:?}"
        );
    }

    /// P1 process authority: cross-process inspection and fd-stealing calls
    /// (ptrace, process_vm_readv/writev) are policy-denied, and the pidfd
    /// family (pidfd_send_signal 424, pidfd_open 434, pidfd_getfd 438) is
    /// unimplemented (ENOSYS), so none can name another tenant's process or
    /// fd. Adding any of them to SUPPORTED must first route through
    /// `ownership::may_reach` and update this pin.
    #[test]
    fn cross_process_authority_syscalls_stay_unreachable() {
        for nr in [101u64, 310, 311] {
            assert_eq!(classify(nr), SyscallClass::DeniedSecurityPolicy, "{nr}");
        }
        for nr in [424u64, 434, 438] {
            assert!(supported(nr).is_none(), "{nr} needs a may_reach review");
            assert!(returns_enosys(nr), "{nr} must stay ENOSYS");
        }
    }

    #[test]
    fn legacy_syscalls_name_a_supported_or_planned_modern_call() {
        for s in SUPPORTED {
            if let Abi::Legacy { modern } = s.abi {
                let target = SUPPORTED.iter().find(|t| t.name == modern);
                let planned = PLANNED_SYSCALLS.iter().any(|p| p.1 == modern);
                assert!(
                    target.is_some_and(|t| t.abi == Abi::Modern) || planned,
                    "legacy {} routes to {modern}, which is neither a modern SUPPORTED nor PLANNED call",
                    s.name
                );
            }
        }
    }

    #[test]
    fn policy_doc_lists_every_classified_syscall() {
        let doc = include_str!("../../../docs/SYSCALL_POLICY.md");
        for s in SUPPORTED {
            assert!(
                doc.contains(&alloc::format!("`{}`", s.name)),
                "doc missing {}",
                s.name
            );
        }
        for p in PLANNED_SYSCALLS {
            assert!(
                doc.contains(&alloc::format!("`{}`", p.1)),
                "doc missing {}",
                p.1
            );
        }
        for &nr in DENIED_SYSCALLS.iter().chain(OBSOLETE_SYSCALLS) {
            assert!(
                doc.contains(&alloc::format!("({nr})")),
                "doc missing denied nr {nr}"
            );
        }
    }
}

/// P3.1: classifying any 64-bit syscall number never panics.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_p31 {
    #[kani::proof]
    #[kani::unwind(80)]
    fn prove_classify_total_on_any_nr() {
        let _ = super::classify(kani::any());
    }
}
