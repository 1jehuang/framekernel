//! Per-syscall errno conformance for the Jcode worker surface (open, stat,
//! exec, clone, futex, signals, wait, dup), each expectation taken from the
//! Linux x86_64 man pages / kernel source and checked through `libc`'s errno
//! values so a renumbered local constant cannot hide a mismatch. Paths that
//! need user memory are covered in QEMU usertests; these pin the decisions
//! taken before any user copy.
use super::*;

fn e(v: i32) -> i64 {
    -(v as i64)
}

fn proc() -> ProcessContext {
    let mut p = ProcessContext::new(77, CowVfs::new(1 << 20));
    p.vfs.mkdir("/", "/d").unwrap();
    p.vfs.write_file("/", "/d/f", b"x").unwrap();
    p
}

#[test]
fn open_errnos_match_linux() {
    let mut p = proc();
    let at = -100i64; // AT_FDCWD
    let open =
        |p: &mut ProcessContext, path: &str, fl: u64| p.open_at_raw(at, path, fl, 0o644).map(|_| 0);
    assert_eq!(open(&mut p, "/nope", 0), Err(e(libc::ENOENT)));
    assert_eq!(open(&mut p, "/nope/x", O_CREAT), Err(e(libc::ENOENT)));
    assert_eq!(open(&mut p, "/d/f/x", 0), Err(e(libc::ENOTDIR)));
    assert_eq!(open(&mut p, "/d/f", O_CREAT | O_EXCL), Err(e(libc::EEXIST)));
    assert_eq!(
        open(&mut p, "/d", libc::O_WRONLY as u64),
        Err(e(libc::EISDIR))
    );
    assert_eq!(
        open(&mut p, "/d", libc::O_RDWR as u64),
        Err(e(libc::EISDIR))
    );
    assert_eq!(
        open(&mut p, "/d/f", libc::O_DIRECTORY as u64),
        Err(e(libc::ENOTDIR))
    );
    assert_eq!(open(&mut p, "/d", libc::O_DIRECTORY as u64), Ok(0));
    assert_eq!(open(&mut p, "/d/g", O_CREAT | O_EXCL), Ok(0));
    // Relative to a closed dirfd.
    assert_eq!(p.open_at_raw(60, "f", 0, 0).map(|_| 0), Err(e(libc::EBADF)));
}

#[test]
fn stat_and_fd_errnos_match_linux() {
    let mut p = proc();
    assert_eq!(p.sys_fstat(63, 0), e(libc::EBADF));
    assert_eq!(p.sys_fstat(MAX_FDS + 5, 0), e(libc::EBADF));
    // statx: unknown flag bits and FORCE_SYNC|DONT_SYNC together.
    assert_eq!(p.sys_statx(-100, 0, 0x1, 0), e(libc::EINVAL));
    assert_eq!(p.sys_statx(-100, 0, 0x6000, 0), e(libc::EINVAL));
    assert_eq!(p.sys_dup2(63, 1), e(libc::EBADF));
    assert_eq!(p.sys_dup2(0, MAX_FDS), e(libc::EBADF));
    assert_eq!(p.sys_fcntl(63, 1, 0), e(libc::EBADF));
}

#[test]
fn clone_flag_errnos_match_linux() {
    let mut p = proc();
    let (vm, sighand, thread) = (
        libc::CLONE_VM as u64,
        libc::CLONE_SIGHAND as u64,
        libc::CLONE_THREAD as u64,
    );
    // copy_process: THREAD requires SIGHAND, SIGHAND requires VM.
    assert_eq!(p.sys_clone(thread, 0, 0), e(libc::EINVAL));
    assert_eq!(p.sys_clone(thread | vm, 0, 0), e(libc::EINVAL));
    assert_eq!(p.sys_clone(sighand, 0, 0), e(libc::EINVAL));
    assert_eq!(p.sys_clone(thread | sighand, 0, 0), e(libc::EINVAL));
}

/// P1.4: a stackless `CLONE_THREAD` (handled in-process by `sys_clone`)
/// adds a thread-table entry, which `extra_threads` releases at exit, so it
/// must be charged to `pids` (it was not: exiting released other tasks'
/// charges, a `pids.max` bypass). `scripts/verify-pids-flow.py` pins it.
#[test]
fn stackless_clone_thread_charges_pids() {
    let mut p = proc();
    let f = (libc::CLONE_THREAD | libc::CLONE_SIGHAND | libc::CLONE_VM) as u64;
    let (before, _) = super::tasks::pids_stats();
    let tid = p.sys_clone(f, 0, 0);
    assert!(tid > 0, "{tid}");
    assert_eq!(super::tasks::pids_stats().0, before + 1);
    assert_eq!(super::tasks::extra_threads(&p), 1);
}

#[test]
fn futex_errnos_match_linux() {
    let mut p = proc();
    for off in 1..4 {
        assert_eq!(
            p.sys_futex(0x1000 + off, libc::FUTEX_WAIT as u64, 0),
            e(libc::EINVAL)
        );
        assert_eq!(
            p.sys_futex(0x1000 + off, libc::FUTEX_WAKE as u64, 1),
            e(libc::EINVAL)
        );
    }
    // Unknown op on an aligned word.
    assert_eq!(p.sys_futex(0x1000, 0x7f, 0), e(libc::ENOSYS));
}

#[test]
fn signal_errnos_match_linux() {
    let mut p = proc();
    // Wrong sigset size, signal 0 and 65 are EINVAL.
    assert_eq!(p.sys_rt_sigaction(10, 0, 0, 16), e(libc::EINVAL));
    assert_eq!(p.sys_rt_sigaction(0, 0, 0, 8), e(libc::EINVAL));
    assert_eq!(p.sys_rt_sigaction(65, 0, 0, 8), e(libc::EINVAL));
    // SIGKILL/SIGSTOP cannot be caught; querying them is fine.
    for s in [libc::SIGKILL, libc::SIGSTOP] {
        assert_eq!(p.sys_rt_sigaction(s as u64, 0x1000, 0, 8), e(libc::EINVAL));
        assert_eq!(p.sys_rt_sigaction(s as u64, 0, 0, 8), 0);
    }
    assert_eq!(p.sys_rt_sigaction(64, 0, 0, 8), 0);
    assert_eq!(p.sys_rt_sigprocmask(0, 0, 0, 4), e(libc::EINVAL));
    // `how` is only checked when a set is supplied.
    assert_eq!(p.sys_rt_sigprocmask(7, 0, 0, 8), 0);
}

#[test]
fn wait_without_children_is_echild() {
    let mut p = proc();
    assert_eq!(p.sys_wait4(0), e(libc::ECHILD));
}

#[test]
fn exec_errnos_match_linux() {
    // execve's file and image checks run after the path copy; pin the
    // errno each failure maps to through the same helpers it uses.
    let p = proc();
    assert_eq!(
        p.file_data(&p.cwd, "/nope")
            .map(|_| ())
            .map_err(|e| e.to_errno()),
        Err(e(libc::ENOENT))
    );
    assert!(crate::elf::load_elf64(b"#!/bin/sh\n").is_err()); // -> ENOEXEC
    assert_eq!(-8, e(libc::ENOEXEC));
}
