# Linux x86_64 Syscall Policy (`rust-kernel`)

`rust-kernel` implements a **scoped server/CLI Linux x86_64 ABI** (~120–150 syscalls) enforced at runtime and tested by `crates/kernel/src/syscall_policy.rs`.

## 1. Target Supported Surface (~120–150 syscalls)
Designed to run unmodified `jr-rustc`, `jr-cargo`, `mold`, `bash`, `git`, `rg`, `python`, `node`, and `jcode server exec-worker`:

- **File & VFS I/O**: `read`, `write`, `writev`, `pread64`, `pwrite64`, `open`, `openat`, `close`, `lseek`, `stat`, `fstat`, `lstat`, `newfstatat`, `getdents64`, `getcwd`, `chdir`, `mkdirat`, `unlinkat`, `rename`, `renameat2`, `ftruncate`, `readlinkat`, `symlinkat`, `statfs`, `fstatfs`, `dup`, `dup2`, `dup3`, `fcntl`, `flock`, `fchmod`, `fchown`, `utimensat`, `umask`, `pipe2`.
- **Memory & ELF**: `brk`, `mmap` (anonymous + file-backed + CoW), `munmap`, `mprotect`, `mremap`, `arch_prctl` (`ARCH_SET_FS`), `ET_EXEC` / `ET_DYN` (PIE) / `PT_INTERP` (`ld-musl`/`glibc`).
- **Processes, Threads & Signals**: `clone`, `fork`, `vfork`, `execve`, `wait4`, `exit`, `exit_group`, `getpid`, `getppid`, `gettid`, `set_tid_address`, `getuid`/`gid`/`euid`/`egid`, `getpgrp`, `setpgid`, `setsid`, `futex`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `sigaltstack`, `kill`, `tgkill`, `sched_getaffinity`, `prlimit64`.
- **Evented I/O & Networking**: `epoll_create1`, `epoll_ctl`, `epoll_wait`, `poll`, `socket`, `bind`, `connect`, `listen`, `accept4`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`, `shutdown`.
- **Namespaces, Time & Entropy**: `unshare` (`CLONE_NEWNS | CLONE_NEWUSER`), `clock_gettime`, `nanosleep`, `getrandom`, `uname`, `ioctl` (minimal TTY).
- **Virtual Files**: `/dev/null`, `/dev/zero`, `/proc/self/stat`, `/proc/self/exe`, `/proc/cpuinfo`, `/proc/meminfo`, `/sys/fs/cgroup/cpu.stat`, `/sys/fs/cgroup/cgroup.procs`.

## 2. Explicitly Denied Surface (`DENIED_SYSCALLS` in `syscall_policy.rs`)
Blocked **before** syscall dispatch (returns `-ENOSYS`), shrinking the attack and formal-verification surface:

- **Kernel/Hardware Control**: `init_module` (175), `finit_module` (313), `delete_module` (176), `kexec_load` (246), `kexec_file_load` (320), `reboot` (169), `iopl` (172), `ioperm` (173), `modify_ldt` (154), host `mount`/`umount2` (165/166).
- **High-Risk CVE / Side-Channel Surfaces**: `bpf` (321), `io_uring_setup`/`enter`/`register` (425–427), `userfaultfd` (323), `ptrace` (101), `process_vm_readv`/`writev` (310–311), `perf_event_open` (298), `keyctl` (250).
- **Out-of-Scope**: 32-bit `int 0x80` ABI, desktop GPU/audio/Wi-Fi/Bluetooth/USB HID ioctls.
