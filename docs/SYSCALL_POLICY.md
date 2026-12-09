# Linux x86_64 Syscall Policy (`Framekernel`)

`Framekernel` implements a **scoped server/CLI Linux x86_64 ABI** (target ~120–150
syscalls) for unmodified `jr-rustc`, `jr-cargo`, `mold`/`wild`, `bash`, `git`, `rg`,
`python`, `node` and `jcode server exec-worker`. It does not chase the full ~460-call
Linux surface.

**Source of truth:** `crates/kernel/src/syscall_policy.rs`. Its tests drive every
syscall number 0..512 through the real `ProcessContext::dispatch` and fail when:

- a **denied** or **obsolete** syscall returns anything but `-ENOSYS`;
- a syscall in `SUPPORTED` returns `-ENOSYS` (listed but not wired up);
- dispatch handles a syscall that is **not** in `SUPPORTED` (implemented without being classified);
- a number appears in two buckets, or a **legacy** call names a modern replacement that is neither supported nor planned;
- this document is missing any classified syscall name or denied number.

To add a syscall: implement it in `linux_abi.rs`, add it to `SUPPORTED` (or move it
from `PLANNED_SYSCALLS`), and list it here.

## Rules

1. **Modern first.** Implement the modern call (`openat`, `newfstatat`/`statx`,
   `pipe2`, `dup3`, `accept4`, `renameat2`, `faccessat2`, `ppoll`, `pselect6`,
   `epoll_pwait2`, `clone3`, `prlimit64`, `clock_gettime`). Implementation lives there.
2. **Legacy only as a thin shim.** A legacy call is supported only when unmodified
   glibc/musl/Go/Node/Python binaries still issue it on x86_64, and it must route
   to its modern implementation. It must not get its own logic.
3. **Denied and obsolete calls are never implemented.** They are rejected before
   dispatch with `-ENOSYS`.
4. **Stubs are debt.** A stub returns success or a fixed value without full
   semantics. It is tracked so it is replaced by a real implementation when a
   workload depends on it.
5. Linux numbers, struct layouts and `errno` values match exactly.

## 1. Supported: modern

Real: `read`, `write`, `close`, `fstat`, `lseek`, `mmap`, `mprotect`, `munmap`,
`brk`, `rt_sigaction`, `ioctl`, `pread64`, `pwrite64`, `readv`, `writev`, `dup`,
`getpid`, `socket`, `connect`, `sendto`, `recvfrom`, `socketpair`, `clone`,
`execve`, `exit`, `wait4`, `uname`, `fcntl` (POSIX record locks: F_GETLK/F_SETLK/F_SETLKW), `ftruncate`, `getcwd`, `chdir`,
`fchdir`, `getuid`, `getgid`, `geteuid`, `getegid`, `statfs`, `fstatfs`,
`arch_prctl`, `gettid`, `futex`, `sched_getaffinity`, `getdents64`,
`set_tid_address`, `clock_gettime`, `clock_getres`, `exit_group`, `epoll_ctl`,
`openat`, `mkdirat`, `newfstatat`, `unlinkat`, `readlinkat`, `unshare`,
`mount`, `umount2`, `pivot_root` (tenant-private mount ns only, see Mount
policy), `capget`, `capset` (Linux capability sets; full caps inside a new
user ns; `prctl` cap/bounding/ambient/no_new_privs options are real),
`openat2` (`resolve=0` uses the `openat` walk; `RESOLVE_CACHED` alone returns
`EAGAIN`; other resolve policies are unsupported and return `EINVAL` rather
than silently weakening a caller’s path restrictions), `mount_setattr` (ro/nosuid/nodev/noexec and propagation,
`AT_RECURSIVE`; no ID-mapped mounts), `readlink` of `/proc/self/fd/N`,
`signalfd4` (dequeues pending signals in its mask; readable under poll),
`rt_sigpending`, `rt_sigsuspend` (mask restored by sigreturn), `rt_sigqueueinfo` (SI_QUEUE siginfo kept for self-directed
queues), `epoll_create`, `epoll_create1`, `eventfd`, `eventfd2`, `dup3`, `pipe2`, `prlimit64`, `renameat2`, `getrandom`, `statx`,
`close_range`, `faccessat2`, `fchmod`, `fchmodat`, `fchmodat2` (stored 07777
bits carried through snapshots; writes and truncates strip S_ISUID, and S_ISGID
with S_IXGRP, only when a user namespace leaves the caller without CAP_FSETID),
`madvise` (`MADV_DONTNEED` drops/zeroes pages),
`msync` (writes shared file mappings back to the VFS; `MS_ASYNC` is synchronous),
`fsync`, `fdatasync`, `syncfs`, `sync_file_range` (memory-backed VFS: flush
write-back buffer), `waitid` (`P_ALL`/`P_PID`/`P_PGID`, `WNOWAIT`), `sendfile`, `copy_file_range`
(regular-file source; same-file overlap is `EINVAL`), `preadv`, `pwritev`,
`preadv2`, `pwritev2`, `epoll_pwait` (sigmask not applied), `sendmmsg`, `sendmsg`, `recvmsg` (AF_UNIX with `SCM_RIGHTS`;
blocking recvmsg waits for a sender), `splice`
(pipe to/from file or socket; blocks on an empty pipe), `rt_sigprocmask`,
`rt_sigreturn` (Linux `rt_sigframe` with XSAVE `_fpstate` + `fpx_sw_bytes`;
self-directed `kill`/`tgkill` are queued and delivered on syscall return;
a corrupt frame is `SIGSEGV`), `tkill` (thread-directed signals go to that
thread, wake it from a futex wait, and see its own blocked mask), `alarm`, `setitimer`, `getitimer` (`ITIMER_REAL`
only, raises `SIGALRM`; others `EINVAL`). Timed waits (`nanosleep`,
`clock_nanosleep`, `futex`, `poll`/`ppoll`, `select`/`pselect6`, `epoll_wait`)
end early on a pending caught signal as Linux does: `EINTR` (sleeps write the
unslept time to `rem`; poll/select are never restarted), and an untimed
`FUTEX_WAIT` restarts under `SA_RESTART`.

Detached worker hooks: `setpgid` with `(0, 0)` creates the caller's own group, which
survives fork and exec. `getpgrp()` and self `getpgid()` report it. An explicit
`kill(-pgid, sig)` selects live members of that group in the caller's namespace,
including tasks running on other CPUs. A session-root launcher reaps adopted
children with `waitpid`; killing a parked parent does not discard child statuses.
This is not general shell job control: parent-side group assignment, arbitrary
group joins, signaling the session init's group and terminal foreground groups
are outside this verified subset.

Stub: `sched_yield`, `mremap`, `nanosleep`, `shutdown`, `bind`,
`listen`, `getsockname`, `getpeername`, `setsockopt`, `getsockopt`, other `kill` modes,
`flock`, `fchown`, `umask`, `getrusage`, `sysinfo`,
`getppid`, `setsid`, `sigaltstack`, `prctl`, `clock_nanosleep`, `tgkill`,
`pselect6`, `ppoll`, `set_robust_list`, `utimensat`, `accept4`, `rseq`,
non-self `getpgid`, `getsid`, `linkat` (copies,
`AT_FDCWD` only).

## 2. Supported: legacy shims (legacy → modern)

| Legacy | Routes to | Status |
|---|---|---|
| `open` | `openat` | real |
| `stat`, `lstat` | `newfstatat` | real |
| `poll` | `ppoll` | real |
| `access` | `faccessat2` | real |
| `pipe` | `pipe2` | real |
| `select` | `pselect6` | stub |
| `dup2` | `dup3` | real |
| `accept` | `accept4` | stub |
| `truncate` | `ftruncate` | real |
| `rename` | `renameat2` | real |
| `mkdir` | `mkdirat` | real |
| `rmdir`, `unlink` | `unlinkat` | real |
| `link` | `linkat` | stub (copies) |
| `symlink` | `symlinkat` | stub (copies) |
| `readlink` | `readlinkat` | real |
| `chmod` | `fchmodat` | real |
| `chown` | `fchownat` | stub |
| `gettimeofday`, `time` | `clock_gettime` | real |
| `getrlimit`, `setrlimit` | `prlimit64` | real / stub |
| `getpgrp` | `getpgid` | real |
| `fork`, `vfork` | `clone` | real (intercepted in `handle_syscall`) |
| `epoll_wait` | `epoll_pwait2` | real |
| `renameat` | `renameat2` | real |
| `faccessat` | `faccessat2` | real |
| `signalfd` | `signalfd4` | real |

## 3. Planned (in scope, currently `-ENOSYS`)

`symlinkat`, `fchownat`,
`timerfd_create`, `timerfd_settime`, `inotify_init1`, `setns`,
`clone3`, `epoll_pwait2`. Also needed by the target workloads: `procfs` and
`cgroup v2` files (`cpu.stat`, `cpu.weight`, `cgroup.procs`, `cgroup.threads`).

**Mount policy.** `mount`, `umount2`, `pivot_root` and `setns` are permitted only
inside a tenant-private mount namespace created with
`unshare(CLONE_NEWNS | CLONE_NEWUSER)`, and only for bind mounts, `tmpfs`/`proc`
and read-only remounts onto that tenant's CoW overlay. They never reach a host
mount table. This is what `bwrap`-style canonical workspace mounting needs.
Outside such a namespace they fail with `-EPERM`.

## 4. Denied: security policy (`DENIED_SYSCALLS`)

Rejected before dispatch with `-ENOSYS`. Must never be implemented.

- **Kernel/host control**: `syslog` (103), `vhangup` (153), `modify_ldt` (154),
  `adjtimex` (159), `acct` (163), `settimeofday` (164), `swapon` (167),
  `swapoff` (168), `reboot` (169), `iopl` (172), `ioperm` (173), `init_module` (175),
  `delete_module` (176), `quotactl` (179), `clock_settime` (227), `kexec_load` (246),
  `clock_adjtime` (305), `finit_module` (313), `kexec_file_load` (320).
- **High-risk CVE / side-channel / escape surfaces**: `ptrace` (101),
  `add_key` (248), `request_key` (249), `keyctl` (250), `perf_event_open` (298),
  `open_by_handle_at` (304), `process_vm_readv` (310), `process_vm_writev` (311),
  `bpf` (321), `userfaultfd` (323), `io_uring_setup` (425), `io_uring_enter` (426),
  `io_uring_register` (427).

## 5. Denied: obsolete (`OBSOLETE_SYSCALLS`)

Removed from Linux, never implemented upstream, or meaningless on x86_64. Must
never be implemented: `uselib` (134), `ustat` (136), `sysfs` (139), `_sysctl` (156),
`create_module` (174), `get_kernel_syms` (177), `query_module` (178),
`nfsservctl` (180), `getpmsg` (181), `putpmsg` (182), `afs_syscall` (183),
`tuxcall` (184), `security` (185), `set_thread_area` (205), `get_thread_area` (211),
`lookup_dcookie` (212), `epoll_ctl_old` (214), `epoll_wait_old` (215),
`remap_file_pages` (216), `vserver` (236).

## 6. Out of scope

32-bit `int 0x80` / x32 ABI, and desktop GPU/audio/Wi-Fi/Bluetooth/USB HID ioctls.
