//! Linux x86_64 syscall dispatcher, per-process FD table, and pipes (100% safe Rust).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use hal::mm::{self, SpinLock};
use hal::paging::{self, PageFlags};
use hal::syscall::{self, SyscallAction, SyscallArgs};
use hal::{PAGE_SIZE, uaccess};

use crate::filedata::FileData;
use crate::rng::SandboxRng;
use crate::signal;
use crate::thread::ThreadTable;
use crate::vfs::{CowVfs, FileRef};

// Linux x86_64 syscall numbers
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_STAT: u64 = 4;
const SYS_FSTAT: u64 = 5;
const SYS_LSTAT: u64 = 6;
const SYS_POLL: u64 = 7;
const SYS_LSEEK: u64 = 8;
const SYS_MMAP: u64 = 9;
const SYS_MPROTECT: u64 = 10;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_RT_SIGACTION: u64 = 13;
const SYS_RT_SIGPROCMASK: u64 = 14;
const SYS_RT_SIGRETURN: u64 = 15;
const SYS_IOCTL: u64 = 16;
const SYS_PREAD64: u64 = 17;
const SYS_PWRITE64: u64 = 18;
const SYS_READV: u64 = 19;
const SYS_WRITEV: u64 = 20;
const SYS_ACCESS: u64 = 21;
const SYS_PIPE: u64 = 22;
const SYS_SELECT: u64 = 23;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_MREMAP: u64 = 25;
const SYS_DUP: u64 = 32;
const SYS_DUP2: u64 = 33;
const SYS_NANOSLEEP: u64 = 35;
const SYS_GETITIMER: u64 = 36;
const SYS_ALARM: u64 = 37;
const SYS_SETITIMER: u64 = 38;
const SYS_GETPID: u64 = 39;
const SYS_SOCKETPAIR: u64 = 53;
const SYS_SOCKET: u64 = 41;
const SYS_CONNECT: u64 = 42;
const SYS_ACCEPT: u64 = 43;
const SYS_SENDTO: u64 = 44;
const SYS_RECVFROM: u64 = 45;
const SYS_SENDMSG: u64 = 46;
const SYS_SENDMMSG: u64 = 307;
const SYS_RECVMSG: u64 = 47;
const SYS_PREADV: u64 = 295;
const SYS_PWRITEV: u64 = 296;
const SYS_PREADV2: u64 = 327;
const SYS_PWRITEV2: u64 = 328;
const SYS_SHUTDOWN: u64 = 48;
const SYS_BIND: u64 = 49;
const SYS_LISTEN: u64 = 50;
const SYS_GETSOCKNAME: u64 = 51;
const SYS_GETPEERNAME: u64 = 52;
const SYS_SETSOCKOPT: u64 = 54;
const SYS_GETSOCKOPT: u64 = 55;
const SYS_CLONE: u64 = 56;
const SYS_FORK: u64 = 57;
const SYS_VFORK: u64 = 58;
const SYS_EXECVE: u64 = 59;
const SYS_EXIT: u64 = 60;
const SYS_WAIT4: u64 = 61;
const SYS_KILL: u64 = 62;
const SYS_UNAME: u64 = 63;
const SYS_FCNTL: u64 = 72;
const SYS_FLOCK: u64 = 73;
const SYS_LINK: u64 = 86;
const SYS_SYMLINK: u64 = 88;
const SYS_STATX: u64 = 332;
const SYS_TRUNCATE: u64 = 76;
const SYS_FTRUNCATE: u64 = 77;
const SYS_GETCWD: u64 = 79;
const SYS_CHDIR: u64 = 80;
const SYS_FCHDIR: u64 = 81;
const SYS_RENAME: u64 = 82;
const SYS_MKDIR: u64 = 83;
const SYS_RMDIR: u64 = 84;
const SYS_UNLINK: u64 = 87;
const SYS_READLINK: u64 = 89;
const SYS_CHMOD: u64 = 90;
const SYS_FCHMOD: u64 = 91;
const SYS_FCHMODAT: u64 = 268;
const SYS_FCHMODAT2: u64 = 452;
const SYS_CHOWN: u64 = 92;
const SYS_FCHOWN: u64 = 93;
const SYS_UMASK: u64 = 95;
const SYS_GETTIMEOFDAY: u64 = 96;
const SYS_GETRLIMIT: u64 = 97;
const SYS_GETRUSAGE: u64 = 98;
const SYS_SYSINFO: u64 = 99;
const SYS_GETUID: u64 = 102;
const SYS_GETGID: u64 = 104;
const SYS_GETEUID: u64 = 107;
const SYS_GETEGID: u64 = 108;
const SYS_SETPGID: u64 = 109;
const SYS_GETPPID: u64 = 110;
const SYS_GETPGRP: u64 = 111;
const SYS_SETSID: u64 = 112;
const SYS_RT_SIGPENDING: u64 = 127;
const SYS_RT_SIGQUEUEINFO: u64 = 129;
const SYS_RT_SIGSUSPEND: u64 = 130;
const SYS_PAUSE: u64 = 34;
const SYS_SIGALTSTACK: u64 = 131;
const SYS_STATFS: u64 = 137;
const SYS_FSTATFS: u64 = 138;
const SYS_PRCTL: u64 = 157;
const SYS_CAPGET: u64 = 125;
const SYS_SIGNALFD: u64 = 282;
const SYS_SIGNALFD4: u64 = 289;
const SYS_CAPSET: u64 = 126;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_SETRLIMIT: u64 = 160;
const SYS_GETTID: u64 = 186;
const SYS_FUTEX: u64 = 202;
const SYS_SCHED_GETAFFINITY: u64 = 204;
const SYS_GETDENTS64: u64 = 217;
const SYS_SET_TID_ADDRESS: u64 = 218;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_CLOCK_GETRES: u64 = 229;
const SYS_CLOCK_NANOSLEEP: u64 = 230;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_EPOLL_WAIT: u64 = 232;
const SYS_EPOLL_CTL: u64 = 233;
const SYS_EVENTFD: u64 = 284;
const SYS_EVENTFD2: u64 = 290;
const SYS_TGKILL: u64 = 234;
const SYS_TKILL: u64 = 200;
const SYS_WAITID: u64 = 247;
const SYS_SENDFILE: u64 = 40;
const SYS_COPY_FILE_RANGE: u64 = 326;
const SYS_SPLICE: u64 = 275;
const SYS_EPOLL_PWAIT: u64 = 281;
const SYS_OPENAT: u64 = 257;
const SYS_MKDIRAT: u64 = 258;
const SYS_NEWFSTATAT: u64 = 262;

/// `st_mode` of a regular file: `S_IFREG` plus the stored permission bits
/// (tar headers, `O_CREAT` mode under umask, chmod). git's helper lookup
/// (S_ISREG + S_IXUSR) and shells' PATH search depend on the x bit.
fn reg_mode(vfs: &CowVfs, cwd: &str, path: &str) -> u32 {
    0o100000 | u32::from(vfs.file_mode(cwd, path).unwrap_or(0o644))
}

/// Full `st_mode` of any VFS inode: type bits plus stored permissions for
/// regular files, directories (mkdir mode, chmod) and AF_UNIX socket inodes.
fn node_mode(vfs: &CowVfs, cwd: &str, path: &str) -> u32 {
    vfs.st_mode(cwd, path)
        .unwrap_or_else(|_| reg_mode(vfs, cwd, path))
}
const SYS_UNLINKAT: u64 = 263;
const SYS_SYMLINKAT: u64 = 266;
const SYS_READLINKAT: u64 = 267;
const SYS_FACCESSAT: u64 = 269;
const SYS_PSELECT6: u64 = 270;
const SYS_PPOLL: u64 = 271;
const SYS_UNSHARE: u64 = 272;
const SYS_SET_ROBUST_LIST: u64 = 273;
const SYS_UTIMENSAT: u64 = 280;
const SYS_ACCEPT4: u64 = 288;
const SYS_EPOLL_CREATE1: u64 = 291;
const SYS_EPOLL_CREATE: u64 = 213;
const SYS_PIPE2: u64 = 293;
const SYS_DUP3: u64 = 292;
const SYS_PRLIMIT64: u64 = 302;
const SYS_RENAMEAT: u64 = 264;
const SYS_RENAMEAT2: u64 = 316;
const SYS_GETRANDOM: u64 = 318;
const SYS_RSEQ: u64 = 334;
const SYS_CLONE3: u64 = 435;
const SYS_CLOSE_RANGE: u64 = 436;
const SYS_FACCESSAT2: u64 = 439;
const SYS_MADVISE: u64 = 28;
const SYS_MSYNC: u64 = 26;
const SYS_FSYNC: u64 = 74;
const SYS_FDATASYNC: u64 = 75;
const SYS_GETPGID: u64 = 121;
const SYS_GETSID: u64 = 124;
const SYS_TIME: u64 = 201;
const SYS_SYNC_FILE_RANGE: u64 = 277;
const SYS_SYNCFS: u64 = 306;
const SYS_LINKAT: u64 = 265;

// Linux errno values
const ENOENT: i64 = 2;
const EBADF: i64 = 9;
const ENOTDIR: i64 = 20;
const E2BIG: i64 = 7;
const EAGAIN: i64 = 11;
const EACCES: i64 = 13;
const EOVERFLOW: i64 = 75;
const ENOMEM: i64 = 12;
const EFAULT: i64 = 14;
const EINVAL: i64 = 22;
const EOPNOTSUPP: i64 = 95;
/// `__O_TMPFILE` (glibc's `O_TMPFILE` adds `O_DIRECTORY`).
const O_TMPFILE_BIT: u64 = 0o20000000;
const EMFILE: i64 = 24;
/// Tenant `fs.file-max` reached (Linux: system file table full).
const ENFILE: i64 = 23;
const ENOTTY: i64 = 25;
const EPIPE: i64 = 32;
const ESPIPE: i64 = 29;
const ECONNRESET: i64 = 104;
const ERANGE: i64 = 34;
const ENOSYS: i64 = 38;
const ENOSPC: i64 = 28;

const ARCH_SET_FS: u64 = 0x1002;
const ARCH_SET_GS: u64 = 0x1001;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;
const MAP_ANONYMOUS: u64 = 0x20;
// Dedicated heap window above the interpreter and below the mmap arena.
const USER_BRK_BASE: u64 = 0x0000_0080_0900_0000;
const USER_MMAP_BASE: u64 = 0x0000_0080_1000_0000;

// Linux open flags
const O_CREAT: u64 = 0x40;
const O_NOFOLLOW: u64 = 0x2_0000;
const O_PATH: u64 = 0x20_0000;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const O_DIRECTORY_FLAG: u64 = 0x1_0000;
const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;
const O_TRUNC: u64 = 0x200;
const O_EXCL: u64 = 0x80;
const O_APPEND_FLAG: u64 = 0o2000;
const O_CLOEXEC: u64 = 0x80000;
const O_NONBLOCK_FLAG: u64 = 0o4000;
const O_DIRECT_FLAG: u64 = 0o40000;
const AT_FDCWD: i64 = -100;

const MAX_FDS: usize = 64;

#[derive(Clone)]
struct EpollItem {
    // Open-description provenance, retained across private snapshot copies.
    event_identity: Option<Arc<()>>,
    fd: i32,
    events: u32,
    data: u64,
    /// `EPOLLET`: readiness bits already reported and not since re-armed
    /// (by the condition dropping, or an `EAGAIN` on the fd).
    reported: u32,
    /// `EPOLLET`: backlog seen at the last scan (see `fd_level`).
    level: u64,
}

/// Linux `signalfd` state: the watched mask (never SIGKILL/SIGSTOP).
struct SignalFdState {
    mask: u64,
    nonblocking: bool,
}

/// Linux `eventfd` counter (`EFD_SEMAPHORE` / `EFD_NONBLOCK` semantics).
struct EventCounter {
    identity: Arc<()>,
    count: u64,
    semaphore: bool,
    nonblocking: bool,
    /// Its `fs.file-max` charge, released when the counter drops.
    _kobj: crate::quota::KObj,
}

/// Linux default pipe capacity (16 pages); a blocking writer waits for room.
const PIPE_CAP: usize = 64 * 1024;

/// Socket packet queues and listener backlogs: their length.
impl<T> pipe_wake::PipeState for VecDeque<T> {
    fn ready_word(&self) -> u64 {
        self.len() as u64
    }
}

/// eventfd readiness word: the counter itself.
impl pipe_wake::PipeState for EventCounter {
    fn ready_word(&self) -> u64 {
        self.count
    }
}

/// Pipe readiness word: buffered bytes (low 32 bits, never above
/// `PIPE_CAP`) and [`PIPE_HAS_WRITER`].
const PIPE_HAS_WRITER: u64 = 1 << 32;

impl pipe_wake::PipeState for PipeBuf {
    fn ready_word(&self) -> u64 {
        let w = if self.writers != 0 { PIPE_HAS_WRITER } else { 0 };
        self.data.len() as u64 | w
    }
    fn peer(&self) -> Option<alloc::sync::Weak<()>> {
        Some(self.readers.clone())
    }
}

/// A pipe read end: the buffer plus a liveness token (see `PipeBuf::readers`).
#[derive(Clone)]
struct PipeReader(Arc<pipe_wake::PipeCell<PipeBuf>>, Arc<()>);

impl core::ops::Deref for PipeReader {
    type Target = Arc<pipe_wake::PipeCell<PipeBuf>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A read end going away can make the write side `POLLERR`: wake its
/// pollers (queued, drained after this reference is gone).
impl Drop for PipeReader {
    fn drop(&mut self) {
        pipe_wake::note(self.0.key());
    }
}

// Zero is reserved for reconstructed pipes. Saturation disables fresh grants.
static PIPE_SERIAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
struct PipeBuf {
    serial: u64,
    data: VecDeque<u8>,
    writers: usize,
    /// Liveness of the read ends: every [`PipeReader`] (in an fd table, an
    /// in-flight SCM_RIGHTS packet or a snapshot) holds the strong side, so
    /// the last close, exit or drop makes writers see `EPIPE`.
    readers: alloc::sync::Weak<()>,
    read_nonblocking: bool,
    write_nonblocking: bool,
    /// Its `fs.file-max` charge (2: a read and a write file).
    _kobj: crate::quota::KObj,
}

const PACKET_MAX: usize = 4096;
const PACKET_SLOTS: usize = 16;
type Inbox = pipe_wake::PipeCell<VecDeque<Packet>>;

/// One queued AF_UNIX send: its bytes plus SCM_RIGHTS descriptors in flight.
/// An in-flight pipe write end counts as a writer (like the `struct file`
/// reference Linux holds), so it is released when the packet is dropped
/// undelivered and duplicated when a peek or snapshot copies the packet.
#[derive(Default)]
struct Packet {
    data: Vec<u8>,
    rights: Vec<FdEntry>,
    /// Bound `sun_path` of a named datagram/seqpacket sender (what Linux
    /// `recvfrom`/`recvmsg` report as the source); `None` when unbound.
    from: Option<Vec<u8>>,
}

impl Packet {
    fn new(data: Vec<u8>, from: Option<Vec<u8>>) -> Self {
        Packet {
            data,
            rights: Vec::new(),
            from,
        }
    }
}

fn dup_rights(rights: &[FdEntry]) -> Vec<FdEntry> {
    for e in rights {
        if let FdEntry::PipeWrite(p) = e {
            p.lock().writers += 1;
        }
    }
    rights.to_vec()
}

fn release_rights(rights: Vec<FdEntry>) {
    for e in rights {
        if let FdEntry::PipeWrite(p) = e {
            let mut p = p.lock();
            p.writers = p.writers.saturating_sub(1);
        }
    }
}

impl Clone for Packet {
    fn clone(&self) -> Self {
        Packet {
            data: self.data.clone(),
            rights: dup_rights(&self.rights),
            from: self.from.clone(),
        }
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        release_rights(core::mem::take(&mut self.rights));
    }
}

impl core::ops::Deref for Packet {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.data
    }
}

impl core::ops::DerefMut for Packet {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.data
    }
}

/// Connection state of one AF_UNIX open file description, shared by every
/// dup/fork copy of it (Linux keeps it in the `struct sock`).
struct Link {
    peer: alloc::sync::Weak<Inbox>,
    /// This end's inbox gets no more data: the peer did SHUT_WR, or we did
    /// SHUT_RD. Reads drain what is queued, then see EOF.
    rx_eof: Arc<core::sync::atomic::AtomicBool>,
    /// The peer's `rx_eof`: set by our SHUT_WR (and the peer's SHUT_RD).
    tx_eof: Arc<core::sync::atomic::AtomicBool>,
    /// This end's `fs.file-max` charge (set by the creating syscall; the
    /// link lives exactly as long as the socket end).
    kobj: Option<crate::quota::KObj>,
}

impl Link {
    fn new(peer: alloc::sync::Weak<Inbox>) -> Arc<SpinLock<Link>> {
        Arc::new(SpinLock::new(Link {
            peer,
            rx_eof: Arc::default(),
            tx_eof: Arc::default(),
            kobj: None,
        }))
    }

    /// Two linked ends: `a` sends into `b_inbox` and vice versa.
    fn pair(
        a_peer: alloc::sync::Weak<Inbox>,
        b_peer: alloc::sync::Weak<Inbox>,
    ) -> (Arc<SpinLock<Link>>, Arc<SpinLock<Link>>) {
        let (a, b) = Self::pair_raw(a_peer, b_peer);
        (Arc::new(SpinLock::new(a)), Arc::new(SpinLock::new(b)))
    }

    fn pair_raw(
        a_peer: alloc::sync::Weak<Inbox>,
        b_peer: alloc::sync::Weak<Inbox>,
    ) -> (Link, Link) {
        let x: Arc<core::sync::atomic::AtomicBool> = Arc::default();
        let y: Arc<core::sync::atomic::AtomicBool> = Arc::default();
        let a = Link {
            peer: a_peer,
            rx_eof: x.clone(),
            tx_eof: y.clone(),
            kobj: None,
        };
        let b = Link {
            peer: b_peer,
            rx_eof: y,
            tx_eof: x,
            kobj: None,
        };
        (a, b)
    }
}

#[derive(Clone)]
struct LocalSocket {
    portable_private: bool,
    pair_identity: Option<Arc<()>>,
    inbox: Arc<Inbox>,
    /// Peer and shutdown state, shared by dup'd/forked descriptors.
    link: Arc<SpinLock<Link>>,
    /// `SOCK_STREAM`: reads span and split queued chunks (no boundaries).
    stream: bool,
    /// `SOCK_NONBLOCK` / `O_NONBLOCK`, shared by dup'd descriptors.
    nonblocking: Arc<core::sync::atomic::AtomicBool>,
    /// Name/listener state of a socket from `socket(AF_UNIX)` (None for
    /// socketpair ends).
    unix: Option<Arc<unix_sys::UnixMeta>>,
}

/// A closed end changes both ends' readiness (HUP, EPIPE): wake keyed
/// pollers of its inbox and of the peer's (spurious for dup'd copies).
impl Drop for LocalSocket {
    fn drop(&mut self) {
        pipe_wake::note(self.inbox.key());
        if let Some(p) = self.link.lock().peer.upgrade() {
            pipe_wake::note(p.key());
        }
    }
}

impl LocalSocket {
    fn peer(&self) -> alloc::sync::Weak<Inbox> {
        self.link.lock().peer.clone()
    }

    /// The receiving side sees EOF once the queue drains: the peer is gone or
    /// shut down its writes (or we shut down our reads).
    fn eof(&self) -> bool {
        let l = self.link.lock();
        let rx = l.rx_eof.load(core::sync::atomic::Ordering::Acquire);
        // A datagram socket has no connection to lose: it waits for senders.
        if self.unix.as_ref().is_some_and(|m| m.is_dgram()) {
            return rx;
        }
        l.peer.strong_count() == 0 || rx
    }

    /// Where sends go, or EPIPE after SHUT_WR / a vanished peer.
    fn sink(&self) -> Result<Arc<Inbox>, i64> {
        let l = self.link.lock();
        if l.tx_eof.load(core::sync::atomic::Ordering::Acquire) && self.unix_connected_stream() {
            return Err(-EPIPE);
        }
        l.peer.upgrade().ok_or(-EPIPE)
    }

    /// SHUT_WR applies to connection-oriented sockets; a datagram socket's
    /// `connect` target is not a connection.
    fn unix_connected_stream(&self) -> bool {
        self.unix.as_ref().is_none_or(|m| !m.is_dgram())
    }

    /// The source address a receiver sees: a named socket's bound name for
    /// record-oriented sends (Linux copies it from the sending sock).
    fn sender_name(&self) -> Option<Vec<u8>> {
        if self.stream {
            return None;
        }
        self.unix.as_ref()?.bound_name()
    }

    fn send(&self, bytes: &[u8]) -> Result<usize, i64> {
        let peer = self.sink()?;
        // A stream write is short instead of EMSGSIZE.
        let bytes = if self.stream {
            &bytes[..bytes.len().min(PACKET_MAX)]
        } else {
            bytes
        };
        if bytes.len() > PACKET_MAX {
            return Err(-90);
        } // EMSGSIZE
        let mut q = peer.lock();
        if q.len() >= PACKET_SLOTS {
            return Err(-EAGAIN);
        }
        let mut packet = Vec::new();
        packet.try_reserve_exact(bytes.len()).map_err(|_| -ENOMEM)?;
        packet.extend_from_slice(bytes);
        q.try_reserve(1).map_err(|_| -ENOMEM)?;
        q.push_back(Packet::new(packet, self.sender_name()));
        Ok(bytes.len())
    }

    /// `send` carrying SCM_RIGHTS: the descriptors ride with these bytes.
    /// On error the rights are released (the caller's references stay).
    fn send_rights(&self, bytes: &[u8], rights: Vec<FdEntry>) -> Result<usize, i64> {
        let rights = dup_rights(&rights);
        let Ok(peer) = self.sink() else {
            release_rights(rights);
            return Err(-EPIPE);
        };
        let bytes = if self.stream {
            &bytes[..bytes.len().min(PACKET_MAX)]
        } else {
            bytes
        };
        if bytes.len() > PACKET_MAX {
            release_rights(rights);
            return Err(-90);
        }
        let mut q = peer.lock();
        if q.len() >= PACKET_SLOTS || q.try_reserve(1).is_err() {
            drop(q);
            release_rights(rights);
            return Err(-EAGAIN);
        }
        q.push_back(Packet {
            data: bytes.to_vec(),
            rights,
            from: self.sender_name(),
        });
        Ok(bytes.len())
    }

    /// `SOCK_SEQPACKET` receive of one record to user memory, like Linux
    /// `unix_dgram_recvmsg`: the record (and its rights) is dequeued even if
    /// the copy faults, unless MSG_PEEK. Returns (copied ok, bytes copied,
    /// record length, rights).
    fn recv_record_to(
        &self,
        max: usize,
        flags: u64,
        put: impl FnOnce(&[u8]) -> bool,
    ) -> Result<(bool, usize, usize, Vec<FdEntry>, Option<Vec<u8>>), i64> {
        let eof = self.eof();
        let mut q = self.inbox.lock();
        let Some(packet) = q.front_mut() else {
            return if eof {
                Ok((true, 0, 0, Vec::new(), None))
            } else {
                Err(-EAGAIN)
            };
        };
        let n = max.min(packet.len());
        let ok = put(&packet[..n]);
        let full = packet.len();
        let from = packet.from.clone();
        let rights = if flags & 2 != 0 {
            dup_rights(&packet.rights)
        } else {
            let r = core::mem::take(&mut packet.rights);
            q.pop_front();
            r
        };
        Ok((ok, n, full, rights, from))
    }

    fn recv(&self, dst: &mut [u8], flags: u64) -> Result<usize, i64> {
        self.recv_from(dst, flags).map(|r| r.0)
    }

    /// `recv` plus the record's sender name (always `None` for streams).
    fn recv_from(&self, dst: &mut [u8], flags: u64) -> Result<(usize, Option<Vec<u8>>), i64> {
        let mut q = self.inbox.lock();
        if self.stream && !q.is_empty() {
            let peek = flags & 2 != 0;
            let mut n = 0;
            let mut i = 0;
            while n < dst.len() && i < q.len() {
                let chunk = &q[i];
                let take = chunk.len().min(dst.len() - n);
                dst[n..n + take].copy_from_slice(&chunk[..take]);
                n += take;
                if peek {
                    i += 1;
                } else if take == q[i].len() {
                    q.pop_front();
                } else {
                    q[i].drain(..take);
                }
            }
            return Ok((n, None));
        }
        let Some(packet) = q.front() else {
            drop(q);
            return if self.eof() {
                Ok((0, None))
            } else {
                Err(-EAGAIN)
            };
        };
        let from = packet.from.clone();
        let n = dst.len().min(packet.len());
        dst[..n].copy_from_slice(&packet[..n]);
        let result = if flags & 32 != 0 { packet.len() } else { n }; // MSG_TRUNC
        if flags & 2 == 0 {
            q.pop_front();
        } // MSG_PEEK
        Ok((result, from))
    }

    /// `SOCK_STREAM` receive straight to user memory, like Linux
    /// `unix_stream_read_generic`: `put(off, bytes)` copies and returns how
    /// many bytes landed; only those are consumed (none under MSG_PEEK). The
    /// inbox lock is held throughout so no other reader takes the same bytes.
    /// `Ok(None)` when nothing landed because the first copy faulted.
    /// Rights ride with the first byte of their send: they are taken (or
    /// duplicated under MSG_PEEK) once a byte of that send lands, and the
    /// read stops after such a send, as Linux does.
    fn recv_stream_to(
        &self,
        max: usize,
        flags: u64,
        mut put: impl FnMut(usize, &[u8]) -> usize,
    ) -> Result<(Option<usize>, Vec<FdEntry>), i64> {
        let eof = self.eof();
        let mut q = self.inbox.lock();
        if q.is_empty() {
            return if eof {
                Ok((Some(0), Vec::new()))
            } else {
                Err(-EAGAIN)
            };
        }
        let peek = flags & 2 != 0;
        let mut n = 0;
        let mut i = 0;
        let mut rights = Vec::new();
        while n < max && i < q.len() {
            let take = q[i].len().min(max - n);
            let got = put(n, &q[i][..take]);
            n += got;
            let had_rights = got > 0 && !q[i].rights.is_empty();
            if had_rights {
                rights = if peek {
                    dup_rights(&q[i].rights)
                } else {
                    core::mem::take(&mut q[i].rights)
                };
            }
            if peek {
                i += 1;
            } else if got == q[i].len() {
                q.pop_front();
            } else {
                q[i].drain(..got);
            }
            if got < take {
                return Ok(((n != 0).then_some(n), rights));
            }
            if had_rights {
                break;
            }
        }
        Ok((Some(n), rights))
    }
}

/// Shared part of a Linux "open file description": `dup`, `dup2`,
/// `fcntl(F_DUPFD)` and `fork` share one offset and the `O_APPEND`
/// status flag, while `open` creates a fresh one.
#[derive(Clone, Default)]
struct FileOff(Arc<FilePos>);

struct FilePos {
    /// Serializes current-position reads, writes and seeks across dup/fork.
    write_lock: SpinLock<()>,
    off: core::sync::atomic::AtomicUsize,
    append: core::sync::atomic::AtomicBool,
    /// `O_ACCMODE` + 1 as opened (0 = unknown: derive from `writable`).
    acc: core::sync::atomic::AtomicU8,
    /// Keeps the open inode (and an unlinked file's data) alive while any
    /// fd shares this description.
    /// Set once (open, thaw or image import).
    hold: SpinLock<Option<Arc<crate::vfs::OpenToken>>>,
}

impl Default for FilePos {
    fn default() -> Self {
        Self {
            write_lock: SpinLock::new(()),
            off: Default::default(),
            append: Default::default(),
            acc: Default::default(),
            hold: SpinLock::new(None),
        }
    }
}

impl FileOff {
    /// Attach the inode liveness token (the first one wins: every fd
    /// sharing this description names the same inode).
    fn hold(&self, tok: Arc<crate::vfs::OpenToken>) {
        self.0.hold.lock().get_or_insert(tok);
    }
    fn new(off: usize) -> Self {
        let f = Self::default();
        f.set(off);
        f
    }
    #[inline]
    fn get(&self) -> usize {
        self.0.off.load(core::sync::atomic::Ordering::Relaxed)
    }
    #[inline]
    fn set(&self, v: usize) {
        self.0.off.store(v, core::sync::atomic::Ordering::Relaxed)
    }
    #[inline]
    fn append(&self) -> bool {
        self.0.append.load(core::sync::atomic::Ordering::Relaxed)
    }
    /// Stored access mode + 1 (0 = unknown), for snapshot images.
    fn acc_raw(&self) -> u8 {
        self.0.acc.load(core::sync::atomic::Ordering::Relaxed)
    }
    fn set_acc_raw(&self, v: u8) {
        self.0.acc.store(v, core::sync::atomic::Ordering::Relaxed)
    }
    fn set_acc(&self, accmode: u64) {
        self.0.acc.store(
            (accmode & 3) as u8 + 1,
            core::sync::atomic::Ordering::Relaxed,
        )
    }
    fn set_append(&self, on: bool) {
        self.0
            .append
            .store(on, core::sync::atomic::Ordering::Relaxed)
    }
}

enum PathObject {
    ProcDirectory {
        ino: u64,
        pid: i64,
        ns: bool,
        root: crate::vfs::DirectoryPin,
    },
    File(String, Arc<crate::vfs::OpenToken>),
    Directory(crate::vfs::DirectoryPin),
    Symlink(u64, crate::vfs::LinkTarget),
}

struct PathDescriptor {
    object: PathObject,
    mode: u32,
    flags: u64,
}

#[derive(Clone)]
enum FdEntry {
    /// No data access. The key and token identify the object selected by the walk.
    Path(Arc<PathDescriptor>),
    Local(LocalSocket),
    ConsoleOut,
    File {
        path: String,
        offset: FileOff,
        writable: bool,
    },
    PipeRead(PipeReader),
    PipeWrite(Arc<pipe_wake::PipeCell<PipeBuf>>),
    /// Interest list: (fd, events, user data, last reported edge-triggered bits).
    Epoll(Arc<SpinLock<Vec<EpollItem>>>),
    EventFd(Arc<pipe_wake::PipeCell<EventCounter>>),
    /// `signalfd4`: reads dequeue pending signals in the mask.
    SignalFd(Arc<SpinLock<SignalFdState>>),
    /// AF_INET socket (TCP or UDP over [`crate::inet`]).
    Socket(Arc<inet_sys::InetFile>),
    /// A socket whose connection was cut by a snapshot thaw: `ECONNRESET`.
    Reset,
}

fn watch_identity(e: &FdEntry) -> Option<Arc<()>> {
    match e {
        FdEntry::Local(s) => s.pair_identity.clone(),
        FdEntry::EventFd(ev) => Some(ev.lock().identity.clone()),
        _ => None,
    }
}
fn identity_matches(a: Option<&Arc<()>>, b: Option<&Arc<()>>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
        (None, None) => true,
        _ => false,
    }
}

/// Whether two fd entries share one open file description (dup/fork).
fn same_description(a: &FdEntry, b: &FdEntry) -> bool {
    use FdEntry as E;
    match (a, b) {
        (E::Path(x), E::Path(y)) => Arc::ptr_eq(x, y),
        (E::Local(x), E::Local(y)) => Arc::ptr_eq(&x.link, &y.link),
        (E::ConsoleOut, E::ConsoleOut) | (E::Reset, E::Reset) => true,
        (E::File { offset: x, .. }, E::File { offset: y, .. }) => Arc::ptr_eq(&x.0, &y.0),
        (E::PipeRead(x), E::PipeRead(y)) => Arc::ptr_eq(&x.0, &y.0),
        (E::PipeWrite(x), E::PipeWrite(y)) => Arc::ptr_eq(x, y),
        (E::Epoll(x), E::Epoll(y)) => Arc::ptr_eq(x, y),
        (E::EventFd(x), E::EventFd(y)) => Arc::ptr_eq(x, y),
        (E::SignalFd(x), E::SignalFd(y)) => Arc::ptr_eq(x, y),
        (E::Socket(x), E::Socket(y)) => Arc::ptr_eq(x, y),
        _ => false,
    }
}

/// VMA protection for `PROT_NONE`: no present bit, so no fault path maps it.
const PROT_NONE_FLAGS: PageFlags = PageFlags(0);

/// Virtual Memory Area for demand-paged `mmap` (O(1) map, 4 KiB lazy `#PF` fault-in).
#[derive(Clone)]
struct Vma {
    start: u64,
    end: u64,
    flags: PageFlags,
    file_data: Option<FileRef>,
    file_off: u64,
    /// Absolute VFS path `file_data` was mapped from: a snapshot image names
    /// unmodified file pages by (path, offset, content digest) instead of
    /// copying them.
    file_path: Option<Arc<str>>,
    shared: bool,
    /// `MAP_SHARED | MAP_ANONYMOUS` backing (page index = `file_off / 4096`),
    /// shared by every split piece and fork copy of the mapping.
    shm: Option<Arc<shm_anon::ShmObject>>,
}

impl vma_list::Span for Vma {
    fn start(&self) -> u64 {
        self.start
    }
    fn end(&self) -> u64 {
        self.end
    }
    fn split_at(&mut self, at: u64) -> Self {
        let mut tail = self.clone();
        tail.start = at;
        // Private anonymous VMAs have no offset to carry.
        if tail.file_data.is_some() || tail.shm.is_some() {
            tail.file_off += at - self.start;
        }
        self.end = at;
        tail
    }
}

/// Full saved Ring 3 thread state for true multi-thread `SyscallAction::SwitchThread`.
#[derive(Clone, Copy)]
struct SavedThread {
    /// Local scheduling hint, not guest state. Consumed when the owner
    /// dispatches this record; a fresh snapshot import starts unmarked.
    owner_turn: bool,
    tid: u64,
    /// The thread's own timed-wait deadline while it is not running.
    wait_deadline: Option<u64>,
    /// The thread's own blocked mask and thread-directed pending signals.
    sig_blocked: u64,
    sig_pending: u64,
    regs: hal::syscall::UserRegs,
    child_tidptr: u64,
    flags: u64,
}

/// A process's (possibly `CLONE_VM`-shared) address-space bookkeeping.
pub(crate) type MmArc = Arc<SpinLock<MmState>>;

/// Linux `mm_struct` bookkeeping: see [`ProcessContext::mm`].
#[derive(Clone)]
pub(crate) struct MmState {
    pub(crate) brk_cur: u64,
    pub(crate) mmap_next: u64,
    pub(crate) vmas: vma_list::VmaList<Vma>,
}

impl MmState {
    fn new_shared() -> Arc<SpinLock<MmState>> {
        Arc::new(SpinLock::new(MmState {
            brk_cur: USER_BRK_BASE,
            mmap_next: USER_MMAP_BASE,
            vmas: vma_list::VmaList::new(),
        }))
    }
}

/// Per-process Linux ABI state (isolated CoW VFS, CSPRNG, brk/mmap, cwd, and FD table).
pub struct ProcessContext {
    pub pid: i64,
    /// Shared by an ordinary process tree, never by independent restores.
    inet_ns: inet_sys::InetNamespace,
    pub cwd: String,
    /// Absolute path of the running executable (`/proc/self/exe`).
    pub exe: String,
    pub vfs: CowVfs,
    pub rng: SandboxRng,
    /// Address-space bookkeeping (VMAs, brk, mmap cursor). Shared by every
    /// `clone(CLONE_VM)` sharer of the same page tables (Linux `mm_struct`),
    /// private otherwise. Lock order: process lock, then `mm`. Never held
    /// across uaccess (the fault path takes it).
    mm: MmArc,
    /// `(rlim_cur, rlim_max)` per resource, inherited across fork and exec.
    pub(crate) rlimits: [(u64, u64); RLIM_NLIMITS],
    /// Capability sets; inherited across fork, transformed by exec.
    pub(crate) caps: crate::caps::Caps,
    last_child_status: Option<(i64, i32)>,
    pub threads: ThreadTable,
    fds: crate::ownership::FdTable<FdEntry>,
    fd_cloexec: [bool; MAX_FDS],
    active_tid: u64,
    /// The pid this process sees for itself (`getpid`, self `kill`/`tgkill`):
    /// its global `pid`, except in a snapshot clone, which keeps the frozen
    /// process's pid and thread ids (a per-clone pid namespace). Global pids
    /// and tids stay unique; tids only ever resolve inside their own thread
    /// group, so a clone's virtual ids never reach another process.
    pub(crate) vpid: i64,
    // Launcher authority, never serialized or supplied by a guest.
    snapshot_principal: Option<core::num::NonZeroU64>,
    active_clear_tid: u64,
    runnable: VecDeque<SavedThread>,
    /// Sibling threads leased to another CPU (`tasks::lease`): running in
    /// Ring 3 there; `regs` is the lease-time image until merged back.
    leased: Vec<(usize, SavedThread)>,
    /// Sibling threads parked in an untimed `FUTEX_WAIT`, keyed by uaddr.
    futex_parked: Vec<(u64, Option<u64>, SavedThread)>,
    /// Scheduler task metadata (parent, PML4, timed wait).
    task: tasks::TaskMeta,
    /// `rt_sigaction` dispositions, index `sig - 1`.
    sigact: Box<crate::signal::SigTable>,
    /// Blocked signal mask (`sigset_t`, bit `sig - 1`).
    sig_blocked: u64,
    /// Pending signals and their `si_code`s, delivered once unblocked.
    sig_pending: u64,
    /// `si_code` per pending signal: SI_USER (0) or SI_TKILL (-6).
    sig_tkill: u64,
    /// `rt_sigqueueinfo` siginfo per pending signal (non-RT signals queue
    /// once, so one slot each); used instead of `kill_siginfo` on delivery.
    sig_qinfo: Vec<(u64, [u8; 128])>,
    /// `rt_sigsuspend` caller mask, restored by the handler's sigreturn
    /// (Linux `saved_sigmask`): set while the temporary mask is in force.
    sigsuspend_saved: Option<u64>,
    /// `sigaltstack` `(ss_sp, ss_size, ss_flags)`; `ss_size == 0` is
    /// SS_DISABLE. Inherited by fork, cleared by exec (fresh context).
    altstack: (u64, u64, u32),
    /// Thread-directed (`tgkill`/`tkill`) pending signals of the active
    /// thread; `sig_pending` is the process-wide set. `sig_blocked` is the
    /// active thread's mask (siblings keep theirs in `SavedThread`).
    thread_pending: u64,
    /// `alarm`/`ITIMER_REAL` (scheduler clock); survives exec, not fork.
    real_timer: crate::timedwait::RealTimer,
    /// Time-namespace style `CLOCK_MONOTONIC` lag (ns): the interval a
    /// thawed snapshot clone spent frozen, excluded from MONOTONIC but not
    /// from BOOTTIME/REALTIME (Linux suspend semantics). Inherited by fork
    /// and exec. Nonzero tasks read clocks via the syscall (vDSO fallback).
    pub(crate) mono_lag: u64,
    /// `CLOCK_BOOTTIME` offset (ns, wrapping): BOOTTIME = host - boot_lag.
    /// 0 locally; an import sets it so BOOTTIME continues from the source's
    /// (`clock_resync::import_boot_lag`). Inherited by fork, exec and thaw.
    pub(crate) boot_lag: u64,
    /// Set by a user #PF that hit cgroup `memory.max`: the fault-kill hook
    /// then delivers SIGKILL (memcg OOM kill) instead of SIGSEGV.
    memcg_oom: core::sync::atomic::AtomicBool,
    /// Set by a user #PF on a shared file page wholly past EOF: the fault
    /// signal is SIGBUS/BUS_ADRERR (Linux `VM_FAULT_SIGBUS`), not SIGSEGV.
    fault_sigbus: core::sync::atomic::AtomicBool,
    /// prctl(2) state: comm, pdeathsig, no_new_privs, dumpable, ...
    pub(crate) prctl: prctl::PrctlState,
}

impl ProcessContext {
    /// Lock this process's address-space bookkeeping. Statement-scoped
    /// uses only where another `mm()` or a fault can follow (non-reentrant).
    pub(crate) fn mm(&self) -> hal::mm::SpinLockGuard<'_, MmState> {
        self.mm.lock()
    }

    /// The shared handle to this process's address-space bookkeeping.
    pub(crate) fn mm_arc(&self) -> &MmArc {
        &self.mm
    }

    /// Is this address space shared with another process (vfork, `CLONE_VM`)?
    pub(crate) fn mm_shared(&self) -> bool {
        Arc::strong_count(&self.mm) > 1
    }

    /// Join `other`'s address-space bookkeeping (`CLONE_VM`).
    pub(crate) fn share_mm_of(&mut self, other: &ProcessContext) {
        self.mm = other.mm.clone();
    }

    /// Give this process private bookkeeping: a copy (fork, snapshot clone)
    /// or fresh state.
    pub(crate) fn set_mm(&mut self, st: MmState) {
        self.mm = Arc::new(SpinLock::new(st));
    }

    fn set_pipe_nonblocking(&self, fd: usize, enabled: bool) -> Result<(), i64> {
        match self.fds.get(fd).and_then(Option::as_ref).ok_or(-EBADF)? {
            FdEntry::PipeRead(pipe) => pipe.lock().read_nonblocking = enabled,
            FdEntry::PipeWrite(pipe) => pipe.lock().write_nonblocking = enabled,
            FdEntry::EventFd(ev) => ev.lock().nonblocking = enabled,
            FdEntry::SignalFd(sf) => sf.lock().nonblocking = enabled,
            FdEntry::Socket(f) => f.sock.lock().nonblocking = enabled,
            FdEntry::Local(sock) => sock
                .nonblocking
                .store(enabled, core::sync::atomic::Ordering::Relaxed),
            _ => return Err(-ENOTTY),
        }
        Ok(())
    }

    fn sys_ioctl(&self, fd: usize, request: u64, argument: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        if self.fds.get(fd).and_then(Option::as_ref).is_none() {
            return -EBADF;
        }
        match request {
            0x5421 => {
                // FIONBIO
                let mut enabled = [0; 4];
                if let Err(e) = self.copy_in(argument, &mut enabled) {
                    return e;
                }
                self.set_pipe_nonblocking(fd, i32::from_le_bytes(enabled) != 0)
                    .map(|()| 0)
                    .unwrap_or_else(|e| e)
            }
            0x541b => {
                // FIONREAD
                let size = match self.fd_entry(fd) {
                    None => return -EBADF,
                    Some(FdEntry::PipeRead(PipeReader(pipe, _)) | FdEntry::PipeWrite(pipe)) => {
                        pipe.lock().data.len()
                    }
                    _ => return -ENOTTY,
                };
                self.copy_out(
                    argument,
                    &(size.min(i32::MAX as usize) as i32).to_le_bytes(),
                )
                .map(|()| 0)
                .unwrap_or_else(|e| e)
            }
            _ => -ENOTTY,
        }
    }

    fn poll_revents(&self, fd: i32, events: u16) -> u16 {
        const POLLIN: u16 = 1;
        const POLLOUT: u16 = 4;
        const POLLERR_BIT: u16 = 8;
        const POLLHUP: u16 = 0x10;
        const POLLNVAL: u16 = 0x20;
        if fd < 0 {
            return 0;
        }
        match self.fds.get(fd as usize).and_then(Option::as_ref) {
            None | Some(FdEntry::Path(_)) => POLLNVAL,
            Some(FdEntry::Local(sock))
                if sock.unix.as_ref().and_then(|m| m.listening()).is_some() =>
            {
                let l = sock.unix.as_ref().and_then(|m| m.listening());
                if l.is_some_and(|l| l.has_pending()) {
                    events & POLLIN
                } else {
                    0
                }
            }
            Some(FdEntry::Local(sock)) => {
                let input = !sock.inbox.lock().is_empty() || sock.eof();
                match sock.sink().ok() {
                    None if sock.eof() => POLLHUP | (events & (POLLIN | POLLOUT)),
                    // SHUT_WR (or an unconnected socket): readable side only.
                    None => (if input { events & POLLIN } else { 0 }) | (events & POLLOUT),
                    Some(peer) => {
                        (if input { events & POLLIN } else { 0 })
                            | (if peer.lock().len() < PACKET_SLOTS {
                                events & POLLOUT
                            } else {
                                0
                            })
                    }
                }
            }
            // K-p5: published readiness, no pipe lock (see `PipeCell`).
            Some(FdEntry::PipeRead(pipe)) => {
                let w = pipe.ready();
                (if w & (PIPE_HAS_WRITER - 1) == 0 {
                    0
                } else {
                    events & POLLIN
                }) | if w & PIPE_HAS_WRITER == 0 { POLLHUP } else { 0 }
            }
            Some(FdEntry::PipeWrite(pipe)) => {
                let w = pipe.ready();
                if w & PIPE_HAS_WRITER == 0 || !pipe.peer_alive() {
                    POLLERR_BIT | (events & POLLOUT)
                } else if ((w & (PIPE_HAS_WRITER - 1)) as usize) < PIPE_CAP {
                    events & POLLOUT
                } else {
                    0
                }
            }
            Some(FdEntry::ConsoleOut) => events & POLLOUT,
            Some(FdEntry::File { .. }) => events & (POLLIN | POLLOUT),
            Some(FdEntry::EventFd(ev)) => {
                let c = ev.ready();
                (if c > 0 { events & POLLIN } else { 0 })
                    | if c < u64::MAX - 1 {
                        events & POLLOUT
                    } else {
                        0
                    }
            }
            Some(FdEntry::Socket(f)) => inet_sys::revents(f, events),
            Some(FdEntry::SignalFd(sf)) => {
                if self.pending_signals() & sf.lock().mask != 0 {
                    events & POLLIN
                } else {
                    0
                }
            }
            _ => 0,
        }
    }

    /// Readiness reporting for the serialized process path. Waiting for future
    /// events still needs the general blocking scheduler and timeout machinery.
    fn sys_poll(&self, fds_ptr: u64, nfds: u64) -> i64 {
        if nfds > MAX_FDS as u64 {
            return -EINVAL;
        }
        // K-p5: one copy-in and one copy-out per chunk of pollfds (Linux
        // also writes the whole array back), not two copies per fd.
        const CHUNK: u64 = 32;
        let mut ready = 0;
        let mut index = 0;
        while index < nfds {
            let k = (nfds - index).min(CHUNK) as usize;
            let Some(address) = fds_ptr.checked_add(index * 8) else {
                return -EFAULT;
            };
            let mut buf = [0u8; CHUNK as usize * 8];
            let chunk = &mut buf[..k * 8];
            if let Err(e) = self.copy_in(address, chunk) {
                return e;
            }
            for pollfd in chunk.chunks_exact_mut(8) {
                let fd = decode::i32_at(pollfd, 0);
                let events = decode::u16_at(pollfd, 4);
                let revents = self.poll_revents(fd, events);
                pollfd[6..8].copy_from_slice(&revents.to_le_bytes());
                ready += i64::from(revents != 0);
            }
            if let Err(e) = self.copy_out(address, chunk) {
                return e;
            }
            index += k as u64;
        }
        ready
    }

    /// Keyed wait set of a `poll`/`ppoll` that found nothing ready: one
    /// `PipeReadable(pipe)` per polled pipe end (writers' and readers'
    /// changes both wake it, see `pipe_wake`). `None` when any polled fd
    /// is not a pipe: that poll keeps waiting on the global `IO` key.
    ///
    /// Single-threaded callers only: a process with sibling threads blocks
    /// on the wait set of whichever thread rotated last (`block_and_retry`).
    fn poll_wait_keys(&self, fds_ptr: u64, nfds: u64) -> Option<Vec<crate::runq::WaitOn>> {
        if !self.runnable.is_empty() || !self.futex_parked.is_empty() {
            return None;
        }
        let mut keys = Vec::new();
        for index in 0..nfds.min(MAX_FDS as u64) {
            let mut pollfd = [0; 8];
            self.copy_in(fds_ptr.checked_add(index * 8)?, &mut pollfd)
                .ok()?;
            let fd = decode::i32_at(&pollfd, 0);
            if fd < 0 {
                continue;
            }
            self.fd_wait_keys(fd, &mut keys)?;
        }
        (!keys.is_empty()).then_some(keys)
    }

    /// Recover the registered open description even after the registering slot was reused.
    fn watched_slot(&self, i: &EpollItem) -> Option<i32> {
        let id = match &i.event_identity {
            Some(id) => id,
            None => return Some(i.fd),
        };
        let matches = |e: &FdEntry| watch_identity(e).is_some_and(|x| Arc::ptr_eq(&x, id));
        if self
            .fds
            .get(i.fd as usize)
            .and_then(Option::as_ref)
            .is_some_and(matches)
        {
            return Some(i.fd);
        }
        self.fds
            .iter()
            .position(|e| e.as_ref().is_some_and(matches))
            .map(|n| n as i32)
    }
    /// Readiness keys for the actual watched descriptions.
    fn epoll_wait_keys(&self, epfd: u64) -> Option<Vec<crate::runq::WaitOn>> {
        if !self.runnable.is_empty() || !self.futex_parked.is_empty() {
            return None;
        }
        let Some(FdEntry::Epoll(ep)) = self
            .fds
            .get(usize::try_from(epfd).ok()?)
            .and_then(Option::as_ref)
        else {
            return None;
        };
        let fds: Vec<i32> = ep
            .lock()
            .iter()
            .filter_map(|i| self.watched_slot(i))
            .collect();
        let mut keys = Vec::new();
        for fd in fds {
            self.fd_wait_keys(fd, &mut keys)?;
        }
        (!keys.is_empty()).then_some(keys)
    }

    /// Add the readiness keys of `fd` to `keys`; `None` when its readiness
    /// changes are not keyed (it must wait on the global `IO` key).
    fn fd_wait_keys(&self, fd: i32, keys: &mut Vec<crate::runq::WaitOn>) -> Option<()> {
        let mut add = |key: usize| {
            let k = crate::runq::WaitOn::PipeReadable(key);
            if !keys.contains(&k) {
                keys.push(k);
            }
        };
        match self
            .fds
            .get(usize::try_from(fd).ok()?)
            .and_then(Option::as_ref)?
        {
            FdEntry::PipeRead(p) => add(p.key()),
            FdEntry::PipeWrite(p) => add(p.key()),
            FdEntry::EventFd(e) => add(e.key()),
            FdEntry::Socket(_) => add(tasks::NET_KEY),
            FdEntry::SignalFd(_) => add(tasks::sig_key(self.pid)),
            // A named listener: its pending-connection queue.
            FdEntry::Local(l) if l.unix.as_ref().and_then(|m| m.listening()).is_some() => {
                add(l.unix.as_ref()?.listening()?.key());
            }
            // An unconnected named stream socket changes on connect: global key.
            FdEntry::Local(l)
                if l.unix.as_ref().is_some_and(|m| !m.is_dgram())
                    && l.peer().strong_count() == 0 =>
            {
                return None;
            }
            // Connected ends (socketpair or named) and datagram sockets:
            // their own inbox (data, EOF) and the peer's (room, peer gone).
            FdEntry::Local(l) => {
                if let Some(p) = l.peer().upgrade() {
                    add(p.key());
                }
                add(l.inbox.key());
            }
            _ => return None,
        }
        Some(())
    }

    /// `select`/`pselect6` readiness scan over `fd_set`s (no blocking here;
    /// the timeout is handled by `blocking_epilogue`).
    fn sys_select(&self, nfds: u64, rd: u64, wr: u64, ex: u64) -> i64 {
        use crate::timedwait::{fdset_bytes, fdset_get, fdset_put, select_nfds};
        const POLLIN: u16 = 1;
        const POLLPRI: u16 = 2;
        const POLLOUT: u16 = 4;
        const POLLERR: u16 = 8;
        const POLLHUP: u16 = 0x10;
        const POLLNVAL: u16 = 0x20;
        let n = match select_nfds(nfds as i64, MAX_FDS) {
            Ok(n) => n,
            Err(e) => return e,
        };
        let len = fdset_bytes(n);
        let mut sets = [[0u8; MAX_FDS / 8 + 8]; 3];
        for (set, ptr) in sets.iter_mut().zip([rd, wr, ex]) {
            if ptr != 0 {
                if let Err(e) = self.copy_in(ptr, &mut set[..len]) {
                    return e;
                }
            }
        }
        let mut out = [[0u8; MAX_FDS / 8 + 8]; 3];
        let mut ready = 0;
        for fd in 0..n {
            let want = [
                fdset_get(&sets[0], fd),
                fdset_get(&sets[1], fd),
                fdset_get(&sets[2], fd),
            ];
            if !want.iter().any(|&w| w) {
                continue;
            }
            let rev = self.poll_revents(fd as i32, POLLIN | POLLOUT | POLLPRI);
            if rev & POLLNVAL != 0 {
                return -EBADF;
            }
            let got = [
                rev & (POLLIN | POLLHUP | POLLERR) != 0,
                rev & (POLLOUT | POLLERR) != 0,
                rev & POLLPRI != 0,
            ];
            for k in 0..3 {
                if want[k] && got[k] {
                    fdset_put(&mut out[k], fd, true);
                    ready += 1;
                }
            }
        }
        // Nothing ready: leave the caller's sets intact. A blocking select
        // re-runs this handler on wake, and it must still see the fds the
        // caller asked about. `select_zero_sets` clears them only when
        // select really returns 0 (timeout), as Linux does.
        if ready == 0 {
            return 0;
        }
        for (set, ptr) in out.iter().zip([rd, wr, ex]) {
            if ptr != 0 {
                if let Err(e) = self.copy_out(ptr, &set[..len]) {
                    return e;
                }
            }
        }
        ready
    }

    /// Copy `parent`'s fd table (fork) or carry it over (exec, closing
    /// `O_CLOEXEC` slots). Fork is refused with `EMFILE` when the copy would
    /// exceed the tenant's fd quota ([`FDS`]); nothing is changed then.
    fn inherit_fds(&mut self, parent: &Self, exec: bool) -> Result<(), i64> {
        self.inherit_fds_with(parent, exec, false)
    }

    /// [`Self::inherit_fds`]; `force` charges without the limit check
    /// (kernel-held snapshot templates, see `live_snapshot::capture`).
    pub(crate) fn inherit_fds_with(
        &mut self,
        parent: &Self,
        exec: bool,
        force: bool,
    ) -> Result<(), i64> {
        let mut ce = parent.fd_cloexec;
        let fds = parent
            .fds
            .try_inherit(&mut ce, exec, force, |e| {
                if let FdEntry::PipeWrite(pipe) = e {
                    pipe.lock().writers += 1;
                }
            })
            .map_err(|_| -EMFILE)?;
        self.fds = fds;
        self.fd_cloexec = ce;
        Ok(())
    }

    /// Snapshot thaw of a process tree: give the clones private copies of the
    /// pipes, socket pairs, eventfds and epoll sets whose every end the tree
    /// holds (shared consistently between its members), and cut the rest,
    /// which still connect to live processes outside it. A cut pipe write end
    /// gets `EPIPE`, a cut read end EOF after its buffered bytes, a cut socket
    /// pair end `EPIPE` on send and EOF on recv, a cut TCP socket
    /// `ECONNRESET`. Old pipe write ends release their writer counts.
    pub(super) fn sever_external_fds(tree: &mut [&mut ProcessContext]) {
        Self::detach_snapshot_fds(tree, false);
    }

    fn detach_snapshot_fds(tree: &mut [&mut ProcessContext], sockets_only: bool) {
        use alloc::collections::BTreeMap;
        let key = |e: &FdEntry| match e {
            FdEntry::PipeRead(PipeReader(p, _)) | FdEntry::PipeWrite(p) => Arc::as_ptr(p) as usize,
            _ => 0,
        };
        // Freeze owns one template copy and one original per captured slot. Any
        // additional strong description owner (including SCM_RIGHTS) is external.
        let mut counts = BTreeMap::<usize, usize>::new();
        for e in tree.iter().flat_map(|p| p.fds.iter().flatten()) {
            if let FdEntry::Local(s) = e {
                *counts.entry(Arc::as_ptr(&s.link) as usize).or_default() += 1;
            }
        }
        let mut private = BTreeMap::new();
        for e in tree.iter().flat_map(|p| p.fds.iter().flatten()) {
            if let FdEntry::Local(s) = e {
                let key = Arc::as_ptr(&s.link) as usize;
                private.insert(
                    key,
                    s.portable_private
                        && (!sockets_only || Arc::strong_count(&s.link) == 2 * counts[&key]),
                );
            }
        }
        // Pipes with both ends here: old buffer -> (has read, has write).
        let mut ends: BTreeMap<usize, (bool, bool)> = BTreeMap::new();
        // Only descriptor-owned inboxes are eligible peer targets. Build their
        // copies before rewiring links, without ever upgrading an old peer.
        let mut boxes = BTreeMap::new();
        for e in tree.iter().flat_map(|p| p.fds.iter().flatten()) {
            match e {
                FdEntry::PipeRead(_) => ends.entry(key(e)).or_default().0 = true,
                FdEntry::PipeWrite(_) => ends.entry(key(e)).or_default().1 = true,
                FdEntry::Local(s) => {
                    boxes
                        .entry(Arc::as_ptr(&s.inbox) as usize)
                        .or_insert_with(|| {
                            let packets = s
                                .inbox
                                .lock()
                                .iter()
                                .map(|p| Packet {
                                    data: p.data.clone(),
                                    from: p.from.clone(),
                                    // Do not import live capabilities via a queued right.
                                    rights: p.rights.iter().map(|_| FdEntry::Reset).collect(),
                                })
                                .collect();
                            Arc::new(pipe_wake::PipeCell::new(packets))
                        });
                }
                _ => {}
            }
        }
        let mut pipes: BTreeMap<usize, (Arc<pipe_wake::PipeCell<PipeBuf>>, Arc<()>)> =
            BTreeMap::new();
        let mut descriptions = BTreeMap::new();
        let mut flags = BTreeMap::new();
        let mut events: BTreeMap<usize, Arc<pipe_wake::PipeCell<EventCounter>>> = BTreeMap::new();
        let mut epolls = BTreeMap::new();
        let mut files: BTreeMap<usize, FileOff> = BTreeMap::new();
        let mut copy_flag = |old: &Arc<core::sync::atomic::AtomicBool>| {
            flags
                .entry(Arc::as_ptr(old) as usize)
                .or_insert_with(|| {
                    Arc::new(core::sync::atomic::AtomicBool::new(
                        old.load(core::sync::atomic::Ordering::Acquire),
                    ))
                })
                .clone()
        };
        for proc in tree.iter_mut() {
            for fd in 0..proc.fds.len() {
                // Rewritten in place: occupancy (and the fd charge) is unchanged.
                let Some(slot) = proc.fds.entry_mut(fd) else {
                    continue;
                };
                if sockets_only
                    && !matches!(
                        slot,
                        FdEntry::Local(_)
                            | FdEntry::Socket(_)
                            | FdEntry::Epoll(_)
                            | FdEntry::EventFd(_)
                    )
                {
                    continue;
                }
                let e = core::mem::replace(slot, FdEntry::Reset);
                *slot = match e {
                    FdEntry::PipeRead(PipeReader(ref old, _)) | FdEntry::PipeWrite(ref old) => {
                        let k = key(&e);
                        let internal = ends.get(&k).is_some_and(|&(r, w)| r && w);
                        let is_write = matches!(e, FdEntry::PipeWrite(_));
                        let (new, token) = pipes
                            .entry(k)
                            .or_insert_with(|| {
                                let o = old.lock();
                                // Read ends inside the tree share this token;
                                // without one, the map drop leaves writers EPIPE.
                                let token = Arc::new(());
                                let buf = Arc::new(pipe_wake::PipeCell::new(PipeBuf {
                                    serial: 0,
                                    data: if is_write && !internal {
                                        VecDeque::new()
                                    } else {
                                        o.data.clone()
                                    },
                                    writers: 0,
                                    readers: Arc::downgrade(&token),
                                    read_nonblocking: o.read_nonblocking,
                                    write_nonblocking: o.write_nonblocking,
                                    _kobj: KOBJS.charge_forced(2),
                                }));
                                (buf, token)
                            })
                            .clone();
                        if is_write {
                            let mut o = old.lock();
                            o.writers = o.writers.saturating_sub(1);
                            if internal {
                                new.lock().writers += 1;
                            }
                            FdEntry::PipeWrite(new)
                        } else {
                            FdEntry::PipeRead(PipeReader(new, token))
                        }
                    }
                    FdEntry::Local(s) => {
                        let socket = descriptions
                            .entry(Arc::as_ptr(&s.link) as usize)
                            .or_insert_with(|| {
                                let l = s.link.lock();
                                let peer = boxes
                                    .get(&(l.peer.as_ptr() as usize))
                                    .map(Arc::downgrade)
                                    .unwrap_or_default();
                                LocalSocket {
                                    portable_private: private[&(Arc::as_ptr(&s.link) as usize)],
                                    pair_identity: s.pair_identity.clone(),
                                    inbox: boxes[&(Arc::as_ptr(&s.inbox) as usize)].clone(),
                                    link: Arc::new(SpinLock::new(Link {
                                        peer,
                                        rx_eof: copy_flag(&l.rx_eof),
                                        tx_eof: copy_flag(&l.tx_eof),
                                        kobj: Some(KOBJS.charge_forced(1)),
                                    })),
                                    stream: s.stream,
                                    nonblocking: copy_flag(&s.nonblocking),
                                    unix: None,
                                }
                            });
                        FdEntry::Local(socket.clone())
                    }
                    FdEntry::Epoll(list) => FdEntry::Epoll(
                        epolls
                            .entry(Arc::as_ptr(&list) as usize)
                            .or_insert_with(|| Arc::new(SpinLock::new(list.lock().clone())))
                            .clone(),
                    ),
                    FdEntry::EventFd(ev) => FdEntry::EventFd(
                        events
                            .entry(Arc::as_ptr(&ev) as usize)
                            .or_insert_with(|| {
                                let e = ev.lock();
                                Arc::new(pipe_wake::PipeCell::new(EventCounter {
                                    identity: e.identity.clone(),
                                    count: e.count,
                                    semaphore: e.semaphore,
                                    nonblocking: e.nonblocking,
                                    _kobj: KOBJS.charge_forced(1),
                                }))
                            })
                            .clone(),
                    ),
                    FdEntry::Socket(_) => FdEntry::Reset,
                    // Open file descriptions: private copies, still shared
                    // between the clones that shared them before.
                    FdEntry::File {
                        path,
                        offset,
                        writable,
                    } => {
                        let offset = files
                            .entry(Arc::as_ptr(&offset.0) as usize)
                            .or_insert_with(|| {
                                let mut n = FileOff::new(offset.get());
                                // Its inode stays alive in the clones' namespace.
                                if let Some(t) = proc.vfs.rehold(&path) {
                                    n.hold(t);
                                }
                                n.set_append(offset.append());
                                n.0.acc.store(
                                    offset.0.acc.load(core::sync::atomic::Ordering::Relaxed),
                                    core::sync::atomic::Ordering::Relaxed,
                                );
                                n
                            })
                            .clone();
                        FdEntry::File {
                            path,
                            offset,
                            writable,
                        }
                    }
                    other => other,
                };
            }
        }
    }

    fn close_all_fds(&mut self) {
        for fd in 0..self.fds.len() {
            if self.fd_entry(fd).is_some() {
                let _ = self.close_fd(fd);
            }
        }
    }

    pub(crate) fn with_snapshot_principal(mut self, principal: core::num::NonZeroU64) -> Self {
        self.snapshot_principal = Some(principal);
        self
    }

    pub fn new(pid: i64, vfs: CowVfs) -> Self {
        Self::with_inet_ns(pid, vfs, inet_sys::new_namespace())
    }

    /// Launch with trusted, immutable network authority. Ordinary launches and
    /// restored images use a fresh namespace with external egress denied.
    pub fn new_with_egress(pid: i64, vfs: CowVfs, policy: crate::inet::EgressPolicy) -> Self {
        Self::with_inet_ns(pid, vfs, inet_sys::namespace_with_egress(policy))
    }

    fn with_inet_ns(pid: i64, vfs: CowVfs, inet_ns: inet_sys::InetNamespace) -> Self {
        let mut fds: Vec<Option<FdEntry>> = alloc::vec![None; MAX_FDS];
        fds[0] = Some(FdEntry::File {
            path: String::from("/dev/null"),
            offset: FileOff::new(0),
            writable: false,
        });
        fds[1] = Some(FdEntry::ConsoleOut);
        fds[2] = Some(FdEntry::ConsoleOut);
        Self {
            pid,
            inet_ns,
            cwd: String::from("/workspace"),
            exe: String::from("/workspace/bin/rust-kernel"),
            vfs,
            rng: SandboxRng::from_hardware(),
            mm: MmState::new_shared(),
            rlimits: default_rlimits(),
            caps: crate::caps::Caps::for_root(true),
            last_child_status: None,
            threads: ThreadTable::new(pid as u64),
            fds: crate::ownership::FdTable::from_slots_forced(fds, &FDS),
            fd_cloexec: [false; MAX_FDS],
            active_tid: pid as u64,
            vpid: pid,
            snapshot_principal: None,
            active_clear_tid: 0,
            runnable: VecDeque::new(),
            leased: Vec::new(),
            futex_parked: Vec::new(),
            task: tasks::TaskMeta {
                pgid: pid,
                ..Default::default()
            },
            sigact: Box::default(),
            sig_blocked: 0,
            sig_pending: 0,
            sig_tkill: 0,
            sig_qinfo: Vec::new(),
            sigsuspend_saved: None,
            altstack: (0, 0, 0),
            thread_pending: 0,
            real_timer: crate::timedwait::RealTimer::default(),
            mono_lag: 0,
            boot_lag: 0,
            memcg_oom: core::sync::atomic::AtomicBool::new(false),
            fault_sigbus: core::sync::atomic::AtomicBool::new(false),
            prctl: prctl::PrctlState::new(),
        }
    }

    /// pipe/socketpair: both descriptors or neither (`FdTable::alloc_pair`).
    fn alloc_fd_pair(&mut self, a: FdEntry, b: FdEntry) -> Result<(usize, usize), i64> {
        match self.fds.alloc_pair(a, b) {
            Ok((x, y)) => {
                self.set_cloexec(x, false);
                self.set_cloexec(y, false);
                Ok((x, y))
            }
            Err(true) => Err(-EMFILE),
            Err(false) => Err(-ENFILE),
        }
    }

    fn alloc_fd(&mut self, entry: FdEntry) -> Result<usize, i64> {
        match self.fds.alloc(entry) {
            Ok(i) => {
                self.set_cloexec(i, false);
                Ok(i)
            }
            Err((_, true)) => Err(-EMFILE),
            Err((_, false)) => Err(-ENFILE),
        }
    }

    /// Create an in-kernel pipe pair, returning `(read_fd, write_fd)`.
    pub fn create_pipe(&mut self) -> Result<(usize, usize), i64> {
        let kobj = KOBJS.charge(2).map_err(|_| -ENFILE)?;
        let token = Arc::new(());
        let pipe = Arc::new(pipe_wake::PipeCell::new(PipeBuf {
            serial: PIPE_SERIAL
                .fetch_update(
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Relaxed,
                    pipe_serial::advance,
                )
                .unwrap_or(0),
            data: VecDeque::new(),
            writers: 1,
            readers: Arc::downgrade(&token),
            read_nonblocking: false,
            write_nonblocking: false,
            _kobj: kobj,
        }));
        let (rfd, wfd) = self.alloc_fd_pair(
            FdEntry::PipeRead(PipeReader(Arc::clone(&pipe), token)),
            FdEntry::PipeWrite(pipe),
        )?;
        Ok((rfd, wfd))
    }

    /// Open a file in this process's CoW VFS.
    pub fn open_path(&mut self, path: &str, flags: u64) -> Result<usize, i64> {
        self.open_path_mode(path, flags, 0o666)
    }

    /// `open` with the `O_CREAT` mode argument (masked by the fixed umask 022).
    pub fn open_path_mode(&mut self, path: &str, flags: u64, mode: u16) -> Result<usize, i64> {
        if flags & O_PATH != 0 {
            if path.is_empty() {
                return Err(-2);
            }
            let full = if path.starts_with('/') {
                String::from(path)
            } else {
                alloc::format!("{}/{path}", self.cwd)
            };
            if let Some(tail) = full.strip_prefix("/proc/")
                && let Ok((_, _, _, Some(pin), _)) = self.vfs.open_rooted_pinned("/", "/proc", true)
                && let Some(result) = self.open_proc_dir(&pin, tail, flags)
            {
                return result;
            }
            let opened = self
                .vfs
                .open_rooted_pinned("/", &full, flags & O_NOFOLLOW == 0)
                .map_err(|e| e.to_errno())?;
            return self.install_path_fd(opened, flags);
        }
        if flags & O_TMPFILE_BIT != 0 {
            return self.open_tmpfile(path, flags, mode);
        }
        let nofollow = flags & O_NOFOLLOW != 0;
        let norm = self
            .vfs
            .resolve_path(&self.cwd, path, !nofollow)
            .map_err(|e| e.to_errno())?;
        self.open_resolved(norm, flags, mode)
    }

    fn open_resolved(&mut self, norm: String, flags: u64, mode: u16) -> Result<usize, i64> {
        let nofollow = flags & O_NOFOLLOW != 0;
        if nofollow
            && flags & O_PATH == 0
            && self.vfs.has_links()
            && self
                .vfs
                .lst_mode("/", &norm)
                .is_ok_and(|m| m & 0o170000 == 0o120000)
        {
            return Err(-40); // ELOOP
        }
        let writable = (flags & 0x3) != 0;
        // O_CREAT|O_EXCL on any existing name (file or directory): EEXIST.
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL
            && (self.vfs.is_dir("/", &norm) || self.file_data("/", &norm).is_ok())
        {
            return Err(-17);
        }
        if (flags & O_CREAT) != 0 && self.file_data("/", &norm).is_err() {
            self.vfs
                .write_file_mode("/", &norm, &[], mode & 0o7777 & !0o022)
                .map_err(|e| e.to_errno())?;
        } else if (flags & O_TRUNC) != 0 && !self.vfs.is_dir("/", &norm) {
            // Linux truncates even for O_RDONLY|O_TRUNC (permission permitting).
            self.file_data("/", &norm).map_err(|e| match e.to_errno() {
                -2 => self.missing_path_errno(&norm),
                errno => errno,
            })?;
            self.vfs
                .write_file("/", &norm, &[])
                .map_err(|e| e.to_errno())?;
        } else if !writable && (self.vfs.is_dir("/", &norm) || self.is_proc_fd_dir(&norm)) {
            // Allow opening directories read-only for `getdents64`.
        } else {
            // Verify existence. ENOENT becomes ENOTDIR when a path prefix is
            // a regular file (Linux path walk).
            self.file_data("/", &norm).map_err(|e| match e.to_errno() {
                -2 => self.missing_path_errno(&norm),
                errno => errno,
            })?;
            // O_DIRECTORY on a non-directory.
            if flags & O_DIRECTORY_FLAG != 0 {
                return Err(-20);
            }
        }
        let mut offset = FileOff::new(0);
        offset.set_append(flags & O_APPEND_FLAG != 0);
        offset.set_acc(flags);
        // A regular VFS file is named by identity (handle key), so the fd
        // survives rename and unlink of the path it was opened by.
        let special = ["/proc/", "/sys/", "/dev/"]
            .iter()
            .any(|p| norm.starts_with(p));
        let norm = match (!special).then(|| self.vfs.open_handle(&norm)).flatten() {
            Some((key, tok)) => {
                offset.hold(tok);
                key
            }
            None => norm,
        };
        let fd = self.alloc_fd(FdEntry::File {
            path: norm,
            offset,
            writable,
        })?;
        self.set_cloexec(fd, flags & O_CLOEXEC != 0);
        Ok(fd)
    }

    /// `open(dir, O_TMPFILE | O_RDWR|O_WRONLY)`: an unnamed regular file in
    /// `dir` (nlink 0, freed at last close); `linkat` can name it unless
    /// `O_EXCL` was given. Linux errnos: EINVAL without write access, with
    /// `O_CREAT` or without `O_DIRECTORY`; ENOENT/ENOTDIR for `dir`.
    fn open_tmpfile(&mut self, path: &str, flags: u64, mode: u16) -> Result<usize, i64> {
        let acc = flags & 3;
        if flags & O_DIRECTORY_FLAG == 0 || flags & O_CREAT != 0 || acc == 0 || acc == 3 {
            return Err(-EINVAL);
        }
        let dir = self
            .vfs
            .resolve_path(&self.cwd, path, true)
            .map_err(|e| e.to_errno())?;
        let (key, tok) = self
            .vfs
            .tmpfile(&dir, mode & 0o7777 & !0o022, flags & O_EXCL == 0)
            .map_err(|e| match e.to_errno() {
                -2 => self.missing_path_errno(&dir),
                errno => errno,
            })?;
        let offset = FileOff::new(0);
        offset.set_append(flags & O_APPEND_FLAG != 0);
        offset.set_acc(flags);
        offset.hold(tok);
        let fd = self.alloc_fd(FdEntry::File {
            path: key,
            offset,
            writable: true,
        })?;
        self.set_cloexec(fd, flags & O_CLOEXEC != 0);
        Ok(fd)
    }

    /// Errno for a lookup that found nothing at `norm` (absolute,
    /// normalized): ENOTDIR if some proper prefix is a non-directory,
    /// else ENOENT. Error path only.
    fn missing_path_errno(&self, norm: &str) -> i64 {
        for (i, _) in norm.match_indices('/').skip(1) {
            let prefix = &norm[..i];
            if !self.vfs.is_dir("/", prefix) {
                return if self.file_data("/", prefix).is_ok() {
                    -20
                } else {
                    -2
                };
            }
        }
        -2
    }

    /// Read from an open FD into `dst`.
    pub fn read_fd(&mut self, fd: usize, dst: &mut [u8]) -> Result<usize, i64> {
        let entry = self
            .fds
            .get(fd)
            .and_then(|s| s.as_ref())
            .cloned()
            .ok_or(-EBADF)?;
        match entry {
            FdEntry::Path(_) => Err(-EBADF),
            FdEntry::Local(sock) => sock.recv(dst, 0),
            FdEntry::Socket(f) => self.inet_recv(&f, dst, false).map(|r| r.0),
            FdEntry::Reset => Err(-ECONNRESET),
            FdEntry::ConsoleOut | FdEntry::PipeWrite(_) | FdEntry::Epoll(_) => Err(-EBADF),
            FdEntry::File {
                path,
                offset,
                writable,
            } => {
                let _ = writable;
                let _guard = offset.0.write_lock.lock();
                let data = self.file_data("/", &path).map_err(|e| e.to_errno())?;
                let at = offset.get();
                if at >= data.len() {
                    return Ok(0);
                }
                let n = data.read_at(at, dst);
                offset.set(at + n);
                Ok(n)
            }
            FdEntry::SignalFd(sf) => {
                const SSI: usize = 128;
                if dst.len() < SSI {
                    return Err(-EINVAL);
                }
                let mask = sf.lock().mask;
                let mut n = 0;
                while n + SSI <= dst.len() {
                    let Some(sig) = self.take_pending_signal(mask) else {
                        break;
                    };
                    let si = &mut dst[n..n + SSI];
                    si.fill(0);
                    si[0..4].copy_from_slice(&(sig as u32).to_le_bytes());
                    n += SSI;
                }
                if n == 0 {
                    return Err(-EAGAIN);
                }
                Ok(n)
            }
            FdEntry::EventFd(ev) => {
                if dst.len() < 8 {
                    return Err(-EINVAL);
                }
                let mut e = ev.lock();
                if e.count == 0 {
                    return Err(-EAGAIN);
                }
                let v = if e.semaphore { 1 } else { e.count };
                e.count -= v;
                dst[..8].copy_from_slice(&v.to_le_bytes());
                Ok(8)
            }
            FdEntry::PipeRead(pipe) => {
                let mut p = pipe.lock();
                if dst.is_empty() {
                    return Ok(0);
                }
                if p.data.is_empty() && p.writers != 0 {
                    return Err(-EAGAIN);
                }
                let n = p.data.len().min(dst.len());
                for (slot, b) in dst[..n].iter_mut().zip(p.data.drain(..n)) {
                    *slot = b;
                }
                Ok(n)
            }
        }
    }

    /// Write `src` to an open FD.
    pub fn write_fd(&mut self, fd: usize, src: &[u8]) -> Result<usize, i64> {
        let entry = self
            .fds
            .get(fd)
            .and_then(|s| s.as_ref())
            .cloned()
            .ok_or(-EBADF)?;
        match entry {
            FdEntry::Path(_) => Err(-EBADF),
            FdEntry::Local(sock) => sock.send(src),
            FdEntry::ConsoleOut => {
                crate::stats::add(crate::stats::Ctr::ConsoleBytes, src.len() as u64);
                if console_capture(src) {
                    return Ok(src.len());
                }
                if let Ok(s) = core::str::from_utf8(src) {
                    hal::serial_write_str(s);
                }
                Ok(src.len())
            }
            FdEntry::Socket(f) => self.inet_send(&f, src, None, true),
            FdEntry::PipeRead(_) | FdEntry::Epoll(_) => Err(-EBADF),
            FdEntry::SignalFd(_) => Err(-EINVAL),
            FdEntry::Reset => Err(-ECONNRESET),
            FdEntry::EventFd(ev) => {
                let Some(bytes) = src.get(..8) else {
                    return Err(-EINVAL);
                };
                let v = u64::from_le_bytes(bytes.try_into().map_err(|_| -EINVAL)?);
                if v == u64::MAX {
                    return Err(-EINVAL);
                }
                let mut e = ev.lock();
                if e.count.checked_add(v).is_none_or(|n| n == u64::MAX) {
                    return Err(-EAGAIN);
                }
                e.count += v;
                Ok(8)
            }
            FdEntry::PipeWrite(pipe) => {
                let mut p = pipe.lock();
                if p.writers == 0 || p.readers.strong_count() == 0 {
                    return Err(-EPIPE);
                }
                // Bounded like Linux: a full pipe short-writes, then EAGAIN
                // (a blocking `write` waits for the reader in the gate).
                let n = src.len().min(PIPE_CAP.saturating_sub(p.data.len()));
                if n == 0 && !src.is_empty() {
                    return Err(-EAGAIN);
                }
                crate::stats::add(crate::stats::Ctr::PipeBytes, n as u64);
                p.data.extend(src[..n].iter().copied());
                Ok(n)
            }
            FdEntry::File {
                path,
                offset,
                writable,
            } => {
                if !writable {
                    return Err(-EBADF);
                }
                self.write_current_range(&path, &offset, false, src)?;
                Ok(src.len())
            }
        }
    }

    /// statx/newfstatat fast path: one resolve + one VFS lock
    /// ([`CowVfs::stat_node`]). `None` wherever `file_data` would answer
    /// differently from the stored inode: per-reader cgroup and /proc files,
    /// files with live shared
    /// mappings (their length is settled by writeback).
    fn stat_fast(&self, path: &str) -> Option<crate::vfs::NodeView> {
        if path.contains("/proc/")
            || path.ends_with("cgroup.procs")
            || path.ends_with("cgroup.threads")
        {
            return None;
        }
        // Live shared mappings may hold newer bytes under any name.
        if shm_file::any_in(&self.vfs) {
            return None;
        }
        self.vfs.stat_node(&self.cwd, path)
    }

    fn file_data(&self, cwd: &str, raw: &str) -> Result<FileRef, crate::vfs::VfsError> {
        // Per-reader cgroup membership files: need the caller's pid namespace.
        if raw.ends_with("cgroup.procs") || raw.ends_with("cgroup.threads") {
            let path = CowVfs::normalize_path(cwd, raw)?;
            if path == CGROUP_PROCS_PATH || path == CGROUP_THREADS_PATH {
                let (procs, threads) = tasks::cgroup_members(self);
                let ids = if path == CGROUP_PROCS_PATH {
                    procs
                } else {
                    threads
                };
                let mut text = String::new();
                for id in ids {
                    text.push_str(&alloc::format!("{id}\n"));
                }
                let data = FileData::from_bytes(text.as_bytes())
                    .ok_or(crate::vfs::VfsError::QuotaExceeded)?;
                return Ok(Arc::new(data));
            }
        }
        if raw.contains("/proc/") {
            if let Ok(p) = CowVfs::normalize_path(cwd, raw) {
                if let Some(text) = self.host_proc_file(&p) {
                    let data = FileData::from_bytes(text.as_bytes())
                        .ok_or(crate::vfs::VfsError::QuotaExceeded)?;
                    return Ok(Arc::new(data));
                }
                if let Some(r) = self.proc_self_file(&p) {
                    return r;
                }
            }
        }
        // A file with live shared mappings: their stores are the newest bytes.
        // Only this file's object: other mappings' stores are not its bytes.
        if let Some(o) = shm_file::lookup_path(&self.vfs, cwd, raw) {
            shm_file::writeback_dirty(self, &o);
        }
        self.vfs.read_file(cwd, raw)
    }

    /// Compatibility hook for snapshot and mount callers. Writes publish synchronously.
    pub fn flush_wbuf(&mut self) {}

    fn write_file_range(&mut self, path: &str, offset: usize, src: &[u8]) -> Result<usize, i64> {
        self.write_scalar_range(path, Some(offset), src)
    }

    fn is_write_control(&self, path: &str) -> bool {
        [
            MEMORY_MAX_PATH,
            PIDS_MAX_PATH,
            FILE_MAX_PATH,
            DROP_CACHES_PATH,
            CPU_WEIGHT_PATH,
        ]
        .contains(&path)
            || path == CGROUP_PROCS_PATH
            || path == CGROUP_THREADS_PATH
            || self.vfs.is_ns_control("/", path)
    }

    fn write_current_range(
        &mut self,
        path: &str,
        cursor: &FileOff,
        append: bool,
        src: &[u8],
    ) -> Result<usize, i64> {
        let _guard = cursor.0.write_lock.lock();
        let at = (!(append || cursor.append())).then(|| cursor.get());
        let end = self.write_scalar_range(path, at, src)?;
        if !src.is_empty() {
            cursor.set(end);
        }
        Ok(end)
    }

    /// None selects EOF under the same inode lock that publishes the write.
    fn write_scalar_range(
        &mut self,
        path: &str,
        at: Option<usize>,
        src: &[u8],
    ) -> Result<usize, i64> {
        let shm = shm_file::lookup(&self.vfs, path);
        if let Some(o) = &shm {
            shm_file::writeback_dirty(self, o);
        }
        let (offset, end) = if let Some(offset) = at {
            (offset, self.write_file_range_raw(path, offset, src)?)
        } else if self.is_write_control(path) {
            let offset = self.file_data("/", path).map(|b| b.len()).unwrap_or(0);
            (offset, self.write_file_range_raw(path, offset, src)?)
        } else {
            let offset = self
                .vfs
                .append_range("/", path, src)
                .map_err(|e| e.to_errno())?;
            crate::stats::add(crate::stats::Ctr::WriteBytes, src.len() as u64);
            (offset, offset.checked_add(src.len()).ok_or(-EINVAL)?)
        };
        if let Some(o) = shm {
            o.refresh(offset, end);
        }
        Ok(end)
    }

    fn write_file_range_raw(
        &mut self,
        path: &str,
        offset: usize,
        src: &[u8],
    ) -> Result<usize, i64> {
        if self.vfs.is_ns_control("/", path) {
            self.vfs.ns_control_write(path, offset, src)?;
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == FILE_MAX_PATH {
            let s = core::str::from_utf8(src).map_err(|_| -EINVAL)?;
            let n: u64 = s.trim().parse().map_err(|_| -EINVAL)?;
            // The tenant may lower its own limit, never lift the ceiling.
            KOBJS.set_max(n.min(FILE_MAX));
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == DROP_CACHES_PATH {
            if !may_drop_caches(self.task.ns, self.vfs.in_initial_userns(), self.caps.eff) {
                return Err(-1 /* EPERM */);
            }
            let s = core::str::from_utf8(src).map_err(|_| -EINVAL)?;
            match s.trim().parse::<u8>() {
                Ok(1..=3) => {
                    sweep_shared_ro();
                }
                _ => return Err(-EINVAL),
            }
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == CPU_WEIGHT_PATH {
            crate::stats::set_cpu_weight(crate::stats::parse_cpu_weight(src)?);
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == CGROUP_PROCS_PATH || path == CGROUP_THREADS_PATH {
            // Migrating into the tenant's only cgroup: a member is already
            // there (no-op); anything else is not visible (ESRCH).
            let s = core::str::from_utf8(src).map_err(|_| -EINVAL)?;
            let id: i64 = s.trim().parse().map_err(|_| -EINVAL)?;
            let (procs, threads) = tasks::cgroup_members(self);
            let set = if path == CGROUP_PROCS_PATH {
                procs
            } else {
                threads
            };
            if id != 0 && !set.contains(&id) {
                return Err(-crate::proc::ESRCH);
            }
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == PIDS_MAX_PATH {
            let n = parse_pids_max(src).ok_or(-EINVAL)?;
            // The tenant's own value; the control-plane ceiling still holds.
            tasks::set_pids_max(n.min(tasks::PIDS_MAX));
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        if path == MEMORY_MAX_PATH {
            let frames = parse_memory_max(src).ok_or(-EINVAL)?;
            // Linux hierarchy: the tenant cgroup's own value is stored as
            // written; the control-plane quota is the parent's memory.max,
            // so the effective limit is the minimum of the two.
            let d = hal::mm::current_domain();
            memcg_slot(&MEMCG_TENANT_MAX, d)
                .ok_or(-EINVAL)?
                .store(frames, core::sync::atomic::Ordering::Relaxed);
            apply_memcg_limit(d);
            return offset.checked_add(src.len()).ok_or(-EINVAL);
        }
        let end = offset.checked_add(src.len()).ok_or(-EINVAL)?;
        self.vfs
            .write_range("/", path, offset, src)
            .map_err(|e| e.to_errno())?;
        crate::stats::add(crate::stats::Ctr::WriteBytes, src.len() as u64);
        Ok(end)
    }

    /// `write_file_range` reading the `len` source bytes directly from user
    /// memory at `user_ptr`. On `EFAULT` the file is left unchanged.
    fn write_file_range_from_user(
        &mut self,
        path: &str,
        offset: Option<usize>,
        user_ptr: u64,
        len: usize,
        cursor: Option<&FileOff>,
    ) -> Result<usize, i64> {
        let publish = |p: &mut Self, src: &[u8]| match cursor {
            Some(c) => p.write_current_range(path, c, false, src),
            None => p.write_scalar_range(path, offset, src),
        };
        if self.is_write_control(path) {
            // Control file: tiny write, parse it instead of buffering.
            let mut kbuf = [0u8; 256];
            let src = kbuf.get_mut(..len).ok_or(-EINVAL)?;
            self.copy_in(user_ptr, src)?;
            return publish(self, src);
        }
        if let Some(at) = offset {
            at.checked_add(len).ok_or(-EINVAL)?;
        }
        // No VFS lock or mutable inode data is held across a demand fault.
        let mut staged = Vec::new();
        staged.try_reserve_exact(len).map_err(|_| -ENOMEM)?;
        staged.resize(len, 0);
        self.copy_in(user_ptr, &mut staged)?;
        publish(self, &staged)
    }

    /// Close an open FD.
    pub fn close_fd(&mut self, fd: usize) -> Result<(), i64> {
        let entry = self.fds.take(fd).ok_or(-EBADF)?;
        self.set_cloexec(fd, false);
        if let FdEntry::File { path, .. } = &entry {
            let mut t = crate::reclock::LOCKS.lock();
            if !t.is_empty() {
                t.release_file(self.vfs.ns_id(), path, self.pid);
            }
        }
        if let FdEntry::PipeWrite(pipe) = entry {
            let mut p = pipe.lock();
            p.writers = p.writers.saturating_sub(1);
        }
        Ok(())
    }

    pub fn dispatch(&mut self, args: SyscallArgs) -> SyscallAction {
        if self.isolated_fork_child() {
            match args.nr {
                SYS_MMAP | SYS_MREMAP | SYS_MPROTECT | SYS_MUNMAP => {
                    return SyscallAction::Return(-ENOMEM);
                }
                SYS_BRK => return SyscallAction::Return(self.mm().brk_cur as i64),
                _ => (),
            }
        }
        if crate::syscall_policy::is_denied(args.nr) {
            return SyscallAction::Return(-ENOSYS);
        }
        let ret = match args.nr {
            SYS_READ => self.sys_read(args.a1, args.a2, args.a3),
            SYS_WRITE => self.sys_write(args.a1, args.a2, args.a3),
            SYS_OPEN => self.sys_openat(AT_FDCWD, args.a1, args.a2, args.a3),
            SYS_CLOSE => self
                .close_fd(args.a1 as usize)
                .map(|()| 0)
                .unwrap_or_else(|e| e),
            SYS_STAT => self.sys_newfstatat(AT_FDCWD, args.a1, args.a2, 0),
            SYS_LSTAT => self.sys_newfstatat(AT_FDCWD, args.a1, args.a2, AT_SYMLINK_NOFOLLOW),
            SYS_FSTAT => self.sys_fstat(args.a1 as usize, args.a2),
            SYS_POLL => self.sys_poll(args.a1, args.a2),
            SYS_LSEEK => self.sys_lseek(args.a1 as usize, args.a2 as i64, args.a3 as u32),
            SYS_MMAP => self.sys_mmap(args.a1, args.a2, args.a3, args.a4, args.a5 as i64, args.a6),
            SYS_MPROTECT => self.sys_mprotect(args.a1, args.a2, args.a3),
            SYS_MUNMAP => self.sys_munmap(args.a1, args.a2),
            SYS_BRK => self.sys_brk(args.a1),
            SYS_RT_SIGACTION => self.sys_rt_sigaction(args.a1, args.a2, args.a3, args.a4),
            SYS_RT_SIGPROCMASK => self.sys_rt_sigprocmask(args.a1, args.a2, args.a3, args.a4),
            SYS_SIGALTSTACK => self.sys_sigaltstack(args.a1, args.a2),
            SYS_FCNTL => self.sys_fcntl(args.a1 as usize, args.a2, args.a3),
            SYS_STATX => self.sys_statx(args.a1 as i64, args.a2, args.a3, args.a5),
            SYS_LINK => self.sys_link(args.a1, args.a2, false),
            SYS_SYMLINK => self.sys_symlinkat(args.a1, AT_FDCWD, args.a2),
            // FIONCLEX / FIOCLEX: valid on every open fd (do_vfs_ioctl).
            SYS_IOCTL
                if matches!(args.a2 as u32, 0x5450 | 0x5451)
                    && matches!(self.fds.get(args.a1 as usize), Some(Some(_))) =>
            {
                self.set_cloexec(args.a1 as usize, args.a2 as u32 == 0x5451);
                0
            }
            SYS_IOCTL => self.sys_ioctl(args.a1 as usize, args.a2, args.a3),
            SYS_PREAD64 => self.sys_pread64(args.a1 as usize, args.a2, args.a3, args.a4),
            SYS_PWRITE64 => self.sys_pwrite64(args.a1 as usize, args.a2, args.a3, args.a4),
            SYS_READV => self.sys_readv(args.a1, args.a2, args.a3),
            SYS_WRITEV => self.sys_writev(args.a1, args.a2, args.a3),
            SYS_ACCESS => match argcheck::access_args(args.a2, 0) {
                Ok(()) => self.sys_access(args.a1),
                Err(e) => e,
            },
            SYS_PIPE => self.sys_pipe2(args.a1, 0),
            SYS_SELECT | SYS_PSELECT6 => self.sys_select(args.a1, args.a2, args.a3, args.a4),
            SYS_PPOLL => self.sys_poll(args.a1, args.a2),
            SYS_KILL | SYS_TGKILL | SYS_TKILL => queue_self_signal(self, &args),
            SYS_RT_SIGPENDING => self.sys_rt_sigpending(args.a1, args.a2),
            SYS_RT_SIGQUEUEINFO => self.sys_rt_sigqueueinfo(args.a1, args.a2, args.a3),
            SYS_SCHED_YIELD | SYS_NANOSLEEP | SYS_CLOCK_NANOSLEEP => 0,
            // Handled in blocking_preamble.
            SYS_RT_SIGSUSPEND => -crate::timedwait::EINTR,
            SYS_PRCTL => self.sys_prctl(args.a1, args.a2, args.a3, args.a4, args.a5),
            SYS_CAPGET => self.sys_capget(args.a1, args.a2),
            SYS_CAPSET => self.sys_capset(args.a1, args.a2),
            SYS_SETRLIMIT => self.sys_prlimit64(0, args.a1, args.a2, 0),
            SYS_MREMAP => self.sys_mremap(args.a1, args.a2, args.a3, args.a4),
            SYS_DUP => self.sys_dup(args.a1 as usize),
            SYS_DUP2 => self.sys_dup2(args.a1 as usize, args.a2 as usize),
            SYS_DUP3 => {
                if args.a1 == args.a2 || args.a3 & !O_CLOEXEC != 0 {
                    -EINVAL
                } else {
                    let result = self.sys_dup2(args.a1 as usize, args.a2 as usize);
                    if result >= 0 {
                        self.set_cloexec(result as usize, args.a3 & O_CLOEXEC != 0);
                    }
                    result
                }
            }
            SYS_GETPID => self.vpid,
            // Linux: the caller's thread id (== pid only for the leader).
            SYS_GETTID | SYS_SET_TID_ADDRESS => self.active_tid as i64,
            SYS_SOCKETPAIR => self.sys_socketpair(args.a1, args.a2, args.a3, args.a4),
            SYS_SOCKET if args.a1 == 1 => self.sys_unix_socket(args.a2),
            SYS_SOCKET => self.sys_socket(args.a1, args.a2, args.a3),
            SYS_CONNECT | SYS_ACCEPT | SYS_ACCEPT4 | SYS_BIND | SYS_LISTEN | SYS_GETSOCKNAME
            | SYS_GETPEERNAME
                if self.unix_meta(args.a1).is_some() =>
            {
                match args.nr {
                    SYS_CONNECT => self.sys_unix_connect(args.a1, args.a2, args.a3),
                    SYS_ACCEPT => self.sys_unix_accept(args.a1, args.a2, args.a3, 0),
                    SYS_ACCEPT4 => self.sys_unix_accept(args.a1, args.a2, args.a3, args.a4),
                    SYS_BIND => self.sys_unix_bind(args.a1, args.a2, args.a3),
                    SYS_LISTEN => self.sys_unix_listen(args.a1, args.a2),
                    _ => {
                        self.sys_unix_getname(args.a1, args.a2, args.a3, args.nr == SYS_GETPEERNAME)
                    }
                }
            }
            SYS_SENDTO if args.a5 != 0 && self.unix_meta(args.a1).is_some() => {
                self.sys_unix_sendto_addr(args.a1, args.a2, args.a3, args.a5, args.a6)
            }
            SYS_CONNECT => self.sys_connect(args.a1 as usize, args.a2, args.a3),
            SYS_ACCEPT => self.sys_accept4(args.a1 as usize, args.a2, args.a3, 0),
            SYS_ACCEPT4 => self.sys_accept4(args.a1 as usize, args.a2, args.a3, args.a4),
            SYS_BIND => self.sys_bind(args.a1 as usize, args.a2, args.a3),
            SYS_LISTEN => self.sys_listen(args.a1 as usize, args.a2),
            SYS_SHUTDOWN
                if matches!(
                    self.fds.get(args.a1 as usize),
                    Some(Some(FdEntry::Local(_)))
                ) =>
            {
                self.sys_local_shutdown(args.a1 as usize, args.a2)
            }
            SYS_SHUTDOWN => self.sys_shutdown(args.a1 as usize, args.a2),
            SYS_GETSOCKNAME => self.sys_getname(args.a1 as usize, args.a2, args.a3, false),
            SYS_GETPEERNAME => self.sys_getname(args.a1 as usize, args.a2, args.a3, true),
            SYS_SETSOCKOPT | SYS_GETSOCKOPT
                if matches!(
                    self.fds.get(args.a1 as usize),
                    Some(Some(FdEntry::Local(_)))
                ) =>
            {
                if args.nr == SYS_SETSOCKOPT {
                    self.sys_local_setsockopt(args.a2, args.a3, args.a4, args.a5)
                } else {
                    self.sys_local_getsockopt(args.a1 as usize, args.a2, args.a3, args.a4, args.a5)
                }
            }
            SYS_SETSOCKOPT => {
                self.sys_setsockopt(args.a1 as usize, args.a2, args.a3, args.a4, args.a5)
            }
            SYS_GETSOCKOPT => {
                self.sys_getsockopt(args.a1 as usize, args.a2, args.a3, args.a4, args.a5)
            }
            SYS_SENDTO => self.sys_sendto(
                args.a1 as usize,
                args.a2,
                args.a3,
                args.a4,
                args.a5,
                args.a6,
            ),
            SYS_RECVFROM => self.sys_recvfrom(
                args.a1 as usize,
                args.a2,
                args.a3,
                args.a4,
                args.a5,
                args.a6,
            ),
            SYS_SENDMSG => self.sys_sendmsg(args.a1 as usize, args.a2, args.a3),
            SYS_SENDMMSG => self.sys_sendmmsg(args.a1 as usize, args.a2, args.a3, args.a4),
            SYS_RECVMSG => self.sys_recvmsg(args.a1 as usize, args.a2, args.a3),
            SYS_PREADV | SYS_PREADV2 => {
                let v2 = args.nr == SYS_PREADV2;
                self.sys_preadv(
                    args.a1 as usize,
                    args.a2,
                    args.a3,
                    args.a4,
                    if v2 { args.a6 } else { 0 },
                    v2,
                )
            }
            SYS_PWRITEV | SYS_PWRITEV2 => {
                let v2 = args.nr == SYS_PWRITEV2;
                self.sys_pwritev(
                    args.a1 as usize,
                    args.a2,
                    args.a3,
                    args.a4,
                    if v2 { args.a6 } else { 0 },
                    v2,
                )
            }
            SYS_CLONE => self.sys_clone(args.a1, args.a2, args.a5),
            SYS_FORK | SYS_VFORK | SYS_CLONE3 => -ENOSYS,
            SYS_SET_ROBUST_LIST | SYS_RSEQ => 0,
            SYS_EXECVE => self.sys_execve(args.a1),
            SYS_WAIT4 => self.sys_wait4(args.a2),
            SYS_WAITID => self.sys_waitid(args.a1, args.a2, args.a3, args.a4),
            SYS_SENDFILE => self.sys_sendfile(args.a1 as usize, args.a2 as usize, args.a3, args.a4),
            SYS_COPY_FILE_RANGE => self.sys_copy_file_range(&args),
            SYS_SPLICE => self.sys_splice(&args),
            SYS_GETUID | SYS_GETEUID => self.vfs.ids().0 as i64,
            SYS_GETGID | SYS_GETEGID => self.vfs.ids().1 as i64,
            SYS_GETPPID => tasks::parent_pid_seen(self),
            SYS_GETPGRP => self.task.pgid,
            SYS_SETSID => {
                let own = crate::ownership::own_target(0, self.vpid, self.vpid);
                if let Some(t) = own {
                    tasks::set_own_group(self, t, self.vpid);
                }
                self.vpid
            }
            SYS_SETPGID => {
                let pid = args.a1 as i32 as i64;
                let pgid = args.a2 as i32 as i64;
                let own = crate::ownership::own_target(pid, self.vpid, self.vpid);
                match own {
                    _ if pgid < 0 => -EINVAL,
                    None => -crate::proc::ESRCH,
                    Some(t) if pgid == 0 || pgid == self.vpid => {
                        tasks::set_own_group(self, t, self.vpid);
                        0
                    }
                    Some(_) if pgid == self.task.pgid => 0,
                    Some(_) => -1,
                }
            }
            SYS_UTIMENSAT => 0,
            // Ownership is not modelled, but Linux still validates the
            // target: EBADF for a closed fd, ENOENT/EFAULT for a bad path
            // (syzkaller differential: fchown(-1) returned 0).
            SYS_FLOCK | SYS_FCHOWN => self.fd_or_ebadf(args.a1).unwrap_or_else(|e| e),
            SYS_CHOWN => self.sys_access(args.a1),
            SYS_CHMOD => self.sys_fchmodat(AT_FDCWD, args.a1, args.a2, 0),
            SYS_FCHMODAT => self.sys_fchmodat(args.a1 as i64, args.a2, args.a3, 0),
            SYS_FCHMODAT2 => self.sys_fchmodat(args.a1 as i64, args.a2, args.a3, args.a4),
            SYS_FCHMOD => self.sys_fchmod(args.a1, args.a2),
            SYS_UMASK => 0o022,
            SYS_GETTIMEOFDAY => self.sys_gettimeofday(args.a1),
            SYS_GETRLIMIT => self.sys_getrlimit(args.a1, args.a2),
            SYS_PRLIMIT64 => self.sys_prlimit64(args.a1, args.a2, args.a3, args.a4),
            SYS_GETRUSAGE => self.sys_zero_struct(args.a2, 144),
            SYS_SYSINFO => self.sys_sysinfo(args.a1),
            SYS_STATFS => match self.sys_access(args.a1) {
                0 => self.sys_statfs(args.a2),
                e => e,
            },
            SYS_FSTATFS => match self.fd_or_ebadf(args.a1) {
                Ok(_) => self.sys_statfs(args.a2),
                Err(e) => e,
            },
            SYS_SYMLINKAT => self.sys_symlinkat(args.a1, args.a2 as i64, args.a3),
            SYS_FSYNC | SYS_FDATASYNC => self.sys_fsync(args.a1),
            // syncfs(2) works on any open fd (sockets and pipes included).
            SYS_SYNCFS => match self.fd_or_ebadf(args.a1) {
                Ok(_) => 0,
                Err(e) => e,
            },
            SYS_SYNC_FILE_RANGE => {
                if args.a4 & !7 != 0 {
                    -EINVAL
                } else {
                    self.sys_fsync(args.a1)
                }
            }
            SYS_MADVISE => self.sys_madvise(args.a1, args.a2, args.a3),
            SYS_MSYNC => self.sys_msync(args.a1, args.a2, args.a3),
            SYS_GETPGID | SYS_GETSID => {
                let arg = i64::try_from(args.a1).unwrap_or(-1);
                match crate::ownership::own_target(arg, self.vpid, self.vpid) {
                    Some(t) => self.own_ids(t, args.nr == SYS_GETPGID),
                    None => -crate::proc::ESRCH,
                }
            }
            SYS_TIME => self.sys_time(args.a1),
            SYS_LINKAT => {
                self.sys_linkat(args.a1 as i64, args.a2, args.a3 as i64, args.a4, args.a5)
            }
            SYS_ARCH_PRCTL => self.sys_arch_prctl(args.a1, args.a2),
            SYS_FUTEX if matches!(args.a2 & 0x7f, 3 | 4) => {
                self.sys_futex_requeue(args.a1, args.a2, args.a3, args.a4, args.a6)
            }
            SYS_FUTEX => self.sys_futex(args.a1, args.a2, args.a3),
            SYS_SCHED_GETAFFINITY => self.sys_sched_getaffinity(args.a3),
            SYS_GETDENTS64 => self.sys_getdents64(args.a1 as usize, args.a2, args.a3 as usize),
            SYS_CLOCK_GETTIME => self.sys_clock_gettime(args.a1, args.a2),
            SYS_CLOCK_GETRES => self.sys_clock_getres(args.a1, args.a2),
            SYS_EXIT | SYS_EXIT_GROUP => return SyscallAction::Exit(args.a1 as i32 & 0xff),
            SYS_EPOLL_CREATE1 => self.sys_epoll_create1(args.a1),
            // epoll_create(size): size is only checked to be positive.
            SYS_EPOLL_CREATE => {
                if args.a1 as i32 <= 0 {
                    -EINVAL
                } else {
                    self.sys_epoll_create1(0)
                }
            }
            SYS_EVENTFD => self.sys_eventfd2(args.a1, 0),
            SYS_EVENTFD2 => self.sys_eventfd2(args.a1, args.a2),
            SYS_SIGNALFD4 => self.sys_signalfd4(args.a1, args.a2, args.a3, args.a4),
            SYS_SIGNALFD => self.sys_signalfd4(args.a1, args.a2, args.a3, 0),
            SYS_EPOLL_CTL => {
                self.sys_epoll_ctl(args.a1 as usize, args.a2 as i32, args.a3 as i32, args.a4)
            }
            // epoll_pwait: the sigmask (a5) is not applied during the wait.
            SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => {
                self.sys_epoll_wait(args.a1 as usize, args.a2, args.a3 as usize)
            }
            SYS_UNAME => self.sys_uname(args.a1),
            SYS_TRUNCATE => self.sys_truncate(args.a1, args.a2 as usize),
            SYS_FTRUNCATE => self.sys_ftruncate(args.a1 as usize, args.a2 as usize),
            SYS_GETCWD => self.sys_getcwd(args.a1, args.a2 as usize),
            SYS_CHDIR => self.sys_chdir(args.a1),
            SYS_FCHDIR => self.sys_fchdir(args.a1 as usize),
            SYS_RENAME => self.sys_renameat2(AT_FDCWD, args.a1, AT_FDCWD, args.a2, 0),
            SYS_MKDIR => self.sys_mkdirat(AT_FDCWD, args.a1, args.a2),
            SYS_RMDIR | SYS_UNLINK => self.sys_unlinkat(
                AT_FDCWD,
                args.a1,
                if args.nr == SYS_RMDIR { 512 } else { 0 },
            ),
            SYS_READLINK => self.sys_readlinkat(AT_FDCWD, args.a1, args.a2, args.a3 as usize),
            SYS_OPENAT => self.sys_openat(args.a1 as i64, args.a2, args.a3, args.a4),
            SYS_MKDIRAT => self.sys_mkdirat(args.a1 as i64, args.a2, args.a3),
            SYS_NEWFSTATAT => self.sys_newfstatat(args.a1 as i64, args.a2, args.a3, args.a4),
            SYS_UNLINKAT => self.sys_unlinkat(args.a1 as i64, args.a2, args.a3),
            SYS_READLINKAT => {
                self.sys_readlinkat(args.a1 as i64, args.a2, args.a3, args.a4 as usize)
            }
            SYS_FACCESSAT | SYS_FACCESSAT2 => {
                // faccessat (269) has no flags argument; faccessat2 does.
                let flags = if args.nr == SYS_FACCESSAT2 {
                    args.a4
                } else {
                    0
                };
                match argcheck::access_args(args.a3, flags) {
                    Ok(()) => self.sys_access(args.a2),
                    Err(e) => e,
                }
            }
            SYS_CLOSE_RANGE => self.sys_close_range(args.a1 as usize, args.a2 as usize),
            SYS_UNSHARE => self.sys_unshare(args.a1),
            SYS_MOUNT => self.sys_mount(args.a1, args.a2, args.a3, args.a4),
            SYS_UMOUNT2 => self.sys_umount2(args.a1, args.a2),
            SYS_PIVOT_ROOT => self.sys_pivot_root(args.a1, args.a2),
            SYS_OPENAT2 => self.sys_openat2(args.a1, args.a2, args.a3, args.a4),
            SYS_MOUNT_SETATTR => {
                self.sys_mount_setattr(args.a1, args.a2, args.a3, args.a4, args.a5)
            }
            SYS_PIPE2 => self.sys_pipe2(args.a1, args.a2),
            SYS_RENAMEAT | SYS_RENAMEAT2 => self.sys_renameat2(
                args.a1 as i64,
                args.a2,
                args.a3 as i64,
                args.a4,
                if args.nr == SYS_RENAMEAT2 { args.a5 } else { 0 },
            ),
            SYS_GETRANDOM => match argcheck::getrandom_flags(args.a3) {
                Ok(()) => self.sys_getrandom(args.a1, args.a2),
                Err(e) => e,
            },
            _ => -ENOSYS,
        };
        if ret == -EPIPE {
            self.raise_sigpipe(&args);
        }
        #[cfg(feature = "syscall-trace")]
        if ret < 0 && self.exe.ends_with("clang") {
            let p = match args.nr {
                257 | 262 | 267 | 269 | 332 => self.read_user_cstr(args.a2).unwrap_or_default(),
                2 | 4 | 6 | 21 | 89 => self.read_user_cstr(args.a1).unwrap_or_default(),
                _ => String::new(),
            };
            hal::kprintln!(
                "[clang-err] pid={} nr={} a1={:#x} a3={:#x} ret={} path={}",
                self.pid,
                args.nr,
                args.a1,
                args.a3,
                ret,
                p
            );
        }
        if ret == -EAGAIN && matches!(args.nr, 0 | 1 | 19 | 20 | 43 | 44 | 45 | 46 | 47 | 288) {
            self.epoll_rearm(args.a1 as i32);
        }
        #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
        if ret == -ENOSYS || (ret == -EAGAIN && args.nr != 0 && args.nr != 202) {
            hal::kprintln!(
                "[jcode-errno] pid={} nr={} a1={:#x} ret={}",
                self.pid,
                args.nr,
                args.a1,
                ret
            );
        }
        #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
        {
            use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
            static T: AtomicU64 = AtomicU64::new(0);
            if args.nr == 0 && args.a1 == 0 && ret > 150 {
                T.store(6000, Relaxed);
            }
            if T.load(Relaxed) > 0
                && !matches!(
                    args.nr,
                    435 | 232 | 9 | 10 | 12 | 21 | 257 | 262 | 5 | 13 | 14 | 102 | 104 | 107 | 108
                )
            {
                T.fetch_sub(1, Relaxed);
                hal::kprintln!(
                    "[jtrace] pid={} tid={} nr={} a1={:#x} a2={:#x} a3={:#x} ret={}",
                    self.pid,
                    self.active_tid,
                    args.nr,
                    args.a1,
                    args.a2,
                    args.a3,
                    ret
                );
            }
        }
        #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
        if matches!(args.nr, 0 | 230 | 232) {
            static N: [core::sync::atomic::AtomicU64; 3] =
                [const { core::sync::atomic::AtomicU64::new(0) }; 3];
            let slot = match args.nr {
                0 => 0,
                230 => 1,
                _ => 2,
            };
            let n = N[slot].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n % (1 << 20) < 6 {
                hal::kprintln!(
                    "[jcode-spin] n={} pid={} nr={} a1={:#x} a2={:#x} a3={:#x} a4={:#x} ret={}",
                    n,
                    self.pid,
                    args.nr,
                    args.a1,
                    args.a2,
                    args.a3,
                    args.a4,
                    ret
                );
            }
        }
        SyscallAction::Return(ret)
    }

    fn read_user_cstr(&self, ptr: u64) -> Result<String, i64> {
        read_cstr_chunked(ptr, |at, buf| self.copy_in(at, buf))
    }

    /// One current-position transaction, including the fallible copy. Lock order
    /// is OFD -> VFS/MM, as for current-position writes and SEEK_END. The
    /// OFD guard does not disable interrupts (HAL SpinLock), and contenders
    /// service shootdowns. No VFS guard or usercopy pin spans fault resolution:
    /// file_data returns an owned immutable payload and copy_out drops its
    /// pin before demand-fault handling. This path serves memory-backed files.
    fn read_current_file(
        &self,
        path: &str,
        offset: &FileOff,
        count: usize,
        copy: impl FnOnce(&FileData, usize, usize) -> Result<(), i64>,
    ) -> Result<usize, i64> {
        let _position = offset.0.write_lock.lock();
        let data = self.file_data("/", path).map_err(|e| e.to_errno())?;
        let start = offset.get();
        let n = data.len().saturating_sub(start).min(count).min(64 * 1024);
        if n != 0 {
            copy(&data, start, n)?;
            offset.set(start + n);
        }
        Ok(n)
    }

    fn sys_read(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        // Cargo reads vendored sources in 64 KiB chunks. Borrow the immutable
        // payload directly; do not allocate a bounce buffer or consume the fd
        // offset if copying to user memory fails.
        if let Some(Some(FdEntry::File { path, offset, .. })) = self.fds.get(fd as usize) {
            return self
                .read_current_file(path, offset, count as usize, |data, start, n| {
                    self.copy_out_file(buf_ptr, data, start, n)
                })
                .map_or_else(|e| e, |n| n as i64);
        }
        let len = (count as usize).min(4096);
        if let Some(Some(FdEntry::PipeRead(pipe))) = self.fds.get(fd as usize) {
            return self.pipe_read_to_user(Arc::clone(pipe), buf_ptr, len);
        }
        if let Some(Some(FdEntry::Local(sock))) = self.fds.get(fd as usize) {
            if sock.stream {
                return self.local_stream_recv(fd as usize, buf_ptr, len, 0);
            }
        }
        let mut kbuf = alloc::vec![0u8; len];
        match self.read_fd(fd as usize, &mut kbuf) {
            Ok(n) => {
                if let Err(e) = self.copy_out(buf_ptr, &kbuf[..n]) {
                    return e;
                }
                n as i64
            }
            Err(e) => e,
        }
    }

    /// Pipe read like Linux `pipe_read`: bytes leave the pipe only once they
    /// reached user memory. A fault after a partial copy returns the count
    /// copied; a fault before any byte returns EFAULT with the pipe intact.
    /// The pipe lock is held across the copy so a concurrent reader cannot
    /// take the same bytes.
    fn pipe_read_to_user(
        &mut self,
        pipe: Arc<pipe_wake::PipeCell<PipeBuf>>,
        buf_ptr: u64,
        len: usize,
    ) -> i64 {
        let mut p = pipe.lock();
        if len == 0 {
            return 0;
        }
        if p.data.is_empty() {
            return if p.writers != 0 { -EAGAIN } else { 0 };
        }
        let n = p.data.len().min(len);
        // Straight from the ring's two slices: no bounce allocation (K-p5).
        let (front, back) = p.data.as_slices();
        let a = front.len().min(n);
        let (mut done, mut err) = self.copy_out_prefix(buf_ptr, &front[..a]);
        if done == a && a < n {
            let (d, e) = self.copy_out_prefix(buf_ptr.wrapping_add(a as u64), &back[..n - a]);
            done += d;
            err = e;
        }
        p.data.drain(..done);
        if done == 0 {
            return err;
        }
        done as i64
    }

    /// Copy `src` to user memory a page at a time; returns how many bytes
    /// landed before the first fault and that fault's errno (0 if none).
    fn copy_out_prefix(&self, user_ptr: u64, src: &[u8]) -> (usize, i64) {
        let mut done = 0usize;
        while done < src.len() {
            let at = user_ptr.wrapping_add(done as u64);
            let chunk = ((PAGE_SIZE - (at & (PAGE_SIZE - 1))) as usize).min(src.len() - done);
            if let Err(e) = self.copy_out(at, &src[done..done + chunk]) {
                return (done, e);
            }
            done += chunk;
        }
        (done, 0)
    }

    /// read()/recv() on a `SOCK_STREAM` socketpair: bytes that do not reach
    /// user memory stay queued; a partial copy returns the count copied.
    fn local_stream_recv(&self, fd: usize, buf_ptr: u64, len: usize, flags: u64) -> i64 {
        let Some(Some(FdEntry::Local(sock))) = self.fds.get(fd) else {
            return -EBADF;
        };
        let mut err = -EFAULT;
        let r = sock.recv_stream_to(len, flags, |off, bytes| {
            let (got, e) = self.copy_out_prefix(buf_ptr.wrapping_add(off as u64), bytes);
            if e != 0 {
                err = e;
            }
            got
        });
        match r {
            // read()/recv() have no control buffer: rights are discarded.
            Ok((Some(n), rights)) => {
                release_rights(rights);
                n as i64
            }
            Ok((None, rights)) => {
                release_rights(rights);
                err
            }
            Err(e) => e,
        }
    }

    fn sys_write(&mut self, fd: u64, buf_ptr: u64, count: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        if count > PACKET_MAX as u64
            && matches!(self.fds.get(fd as usize), Some(Some(FdEntry::Local(_))))
        {
            return -90;
        }
        let cap = match self.fds.get(fd as usize) {
            Some(Some(FdEntry::File { .. })) => 64 * 1024,
            // A blocking stream send queues all of it (restarting as needed).
            Some(Some(FdEntry::Socket(_))) => 1 << 20,
            _ => 4096,
        };
        let len = (count as usize).min(cap);
        if let Some(Some(FdEntry::File {
            path,
            offset,
            writable: true,
        })) = self.fds.get(fd as usize).cloned()
        {
            return match self.write_file_range_from_user(&path, None, buf_ptr, len, Some(&offset)) {
                Ok(_) => len as i64,
                Err(e) => e,
            };
        }
        let mut kbuf = alloc::vec![0u8; len];
        if let Err(e) = self.copy_in(buf_ptr, &mut kbuf) {
            return e;
        }
        if let Some(Some(FdEntry::Socket(f))) = self.fds.get(fd as usize).cloned() {
            return self
                .inet_send(&f, &kbuf, None, false)
                .map(|n| n as i64)
                .unwrap_or_else(|e| e);
        }
        self.write_fd(fd as usize, &kbuf)
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_lseek(&mut self, fd: usize, offset: i64, whence: u32) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        let entry = match self.fds.get(fd).and_then(|s| s.as_ref()).cloned() {
            Some(e) => e,
            None => return -EBADF,
        };
        if let FdEntry::File {
            path,
            offset: cur,
            writable,
        } = entry
        {
            let _guard = cur.0.write_lock.lock();
            let base = match whence {
                0 => 0,
                1 => cur.get() as i64,
                2 => self.file_data("/", &path).map(|b| b.len()).unwrap_or(0) as i64,
                _ => return -EINVAL,
            };
            let Some(next) = base.checked_add(offset) else {
                return -EINVAL;
            };
            if next < 0 {
                return -EINVAL;
            }
            let _ = (path, writable);
            cur.set(next as usize);
            next
        } else if matches!(
            entry,
            FdEntry::PipeRead(_)
                | FdEntry::PipeWrite(_)
                | FdEntry::Socket(_)
                | FdEntry::Local(_)
                | FdEntry::Reset
        ) {
            -ESPIPE
        } else {
            -EINVAL
        }
    }

    fn sys_uname(&self, buf_ptr: u64) -> i64 {
        let mut uts = [0u8; 65 * 6];
        let fields: [&[u8]; 5] = [
            b"Linux",
            b"rust-kernel",
            b"6.12.0-rust-kernel",
            b"#1 SMP rust-kernel framekernel",
            b"x86_64",
        ];
        for (i, f) in fields.iter().enumerate() {
            let start = i * 65;
            uts[start..start + f.len()].copy_from_slice(f);
        }
        self.copy_out(buf_ptr, &uts)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// Fault in any demand-paged VMA pages covering `[addr, addr + len)` so Ring 0
    /// `uaccess::copy_to_user` succeeds on freshly `mmap`'d stacks/buffers.
    fn isolated_fork_child(&self) -> bool {
        // Forked children own a full cloned PML4 and fault normally.
        false
    }
    /// Maps `MAP_SHARED | MAP_ANONYMOUS` memory. Snapshots refuse such a
    /// process (`EINVAL`): a frozen image cannot keep sharing writable
    /// frames with the live processes it was cut from.
    fn has_shm(&self) -> bool {
        self.mm().vmas.iter().any(|v| v.shm.is_some())
    }
    fn private_fork_fault(page: u64, vma: &Vma) -> bool {
        let mut buf = alloc::vec![0u8; PAGE_SIZE as usize];
        let n = vma
            .file_off
            .checked_add(page - vma.start)
            .and_then(|off| usize::try_from(off).ok())
            .zip(vma.file_data.as_ref())
            .map_or(0, |(off, d)| d.read_at(off, &mut buf));
        let bytes = &buf[..n];
        paging::map_serialized_fork_page(
            page,
            &bytes[..bytes.len().min(PAGE_SIZE as usize)],
            vma.flags,
        )
        .is_ok()
    }
    /// Fault in every not-present page of `[addr, addr+len)` through the
    /// regular #PF resolution path. Stops at the first unresolvable page.
    /// `true` if it stopped at cgroup `memory.max` (the syscall returns
    /// `ENOMEM` rather than `EFAULT`).
    fn fault_in_range(&self, addr: u64, len: usize) -> bool {
        self.fault_in_range_rw(addr, len, false)
    }

    /// `fault_in_range`; with `write`, also break object-level CoW of
    /// write-protected `MAP_SHARED` pages (frozen shared memory).
    fn fault_in_range_rw(&self, addr: u64, len: usize, write: bool) -> bool {
        if len == 0 || !uaccess::is_valid_user_range(addr, len) {
            return false;
        }
        let end = (addr
            .saturating_add(len as u64)
            .saturating_add(PAGE_SIZE - 1))
            & !(PAGE_SIZE - 1);
        let mut page = addr & !(PAGE_SIZE - 1);
        while page < end {
            let shm_write = write && self.mm().vmas.find(page).is_some_and(|v| v.shm.is_some());
            if shm_write || paging::translate(page).is_none() {
                let (ok, kind) = resolve_fault(self, page, false, write);
                if !ok {
                    if kind == crate::stats::Fault::MemcgOom {
                        // Linux charges in the fault and runs the memcg OOM
                        // killer there: the caller is SIGKILLed before it
                        // returns to user mode (see `maybe_deliver_signal`).
                        self.memcg_oom
                            .store(true, core::sync::atomic::Ordering::Relaxed);
                        return true;
                    }
                    return false;
                }
            }
            page += PAGE_SIZE;
        }
        false
    }

    /// `copy_from_user` that demand-faults unmapped pages (as Linux does for
    /// a kernel-mode fault in uaccess) and retries once before `EFAULT`.
    fn copy_in(&self, user_ptr: u64, dst: &mut [u8]) -> Result<(), i64> {
        uaccess::copy_from_user(user_ptr, dst).or_else(|_| {
            if self.fault_in_range(user_ptr, dst.len()) {
                return Err(-ENOMEM);
            }
            uaccess::copy_from_user(user_ptr, dst)
        })
    }

    /// Copy `n` bytes of `data` from `off` to user memory page by page,
    /// straight from the file frames (no bounce buffer).
    fn copy_out_file(
        &self,
        user_ptr: u64,
        data: &FileData,
        off: usize,
        n: usize,
    ) -> Result<(), i64> {
        let mut done = 0;
        while done < n {
            let src = data.chunk(off + done);
            let k = src.len().min(n - done);
            if k == 0 {
                return Err(-EFAULT);
            }
            self.copy_out(user_ptr + done as u64, &src[..k])?;
            done += k;
        }
        Ok(())
    }

    /// `copy_to_user` with the same demand-fault retry as `copy_in`.
    fn copy_out(&self, user_ptr: u64, src: &[u8]) -> Result<(), i64> {
        uaccess::copy_to_user(user_ptr, src).or_else(|_| {
            if self.fault_in_range_rw(user_ptr, src.len(), true) {
                return Err(-ENOMEM);
            }
            uaccess::copy_to_user(user_ptr, src)
        })
    }

    fn sys_getcwd(&self, buf_ptr: u64, size: usize) -> i64 {
        let bytes = self.cwd.as_bytes();
        if size < bytes.len() + 1 {
            return -ERANGE;
        }
        let mut out = Vec::with_capacity(bytes.len() + 1);
        out.extend_from_slice(bytes);
        out.push(0);
        self.copy_out(buf_ptr, &out)
            .map(|()| buf_ptr as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_chdir(&mut self, path_ptr: u64) -> i64 {
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.chdir_path(&raw)
    }

    fn chdir_path(&mut self, raw: &str) -> i64 {
        let norm = match self.vfs.resolve_path(&self.cwd, raw, true) {
            Ok(p) => p,
            Err(e) => return e.to_errno(),
        };
        if !self.vfs.is_dir("/", &norm) {
            // A regular file (or a file used as a directory on the way) is
            // ENOTDIR, a missing name ENOENT, as Linux path walk reports.
            return if self.file_data("/", &norm).is_ok() {
                -20
            } else {
                self.missing_path_errno(&norm)
            };
        }
        self.cwd = norm;
        0
    }

    /// Resolve `path` relative to `dirfd` into an absolute path (the `*at` family).
    fn at_path(&self, dirfd: i64, raw: String) -> Result<String, i64> {
        if raw.starts_with('/') || dirfd as i32 == -100 {
            return Ok(raw);
        }
        let base = self.rename_base(dirfd, &raw)?;
        if raw.is_empty() {
            return Err(-2); // ENOENT, not the directory itself
        }
        // Anchor the suffix but leave component validation to the operation's
        // VFS walk, including in namespaces that currently have no symlinks.
        Ok(alloc::format!("{}/{raw}", base.trim_end_matches('/')))
    }

    fn sys_openat(&mut self, dirfd: i64, path_ptr: u64, flags: u64, mode: u64) -> i64 {
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.open_at_raw(dirfd, &raw, flags, mode as u16)
            .map(|fd| fd as i64)
            .unwrap_or_else(|e| e)
    }

    fn open_at_raw(&mut self, dirfd: i64, raw: &str, flags: u64, mode: u16) -> Result<usize, i64> {
        if raw.starts_with('/') || dirfd as i32 == -100 {
            return self.open_path_mode(raw, flags, mode);
        }
        if let Some(FdEntry::Path(desc)) = self.fd_entry(dirfd as i32 as usize)
            && let PathObject::ProcDirectory { pid, ns, root, .. } = &desc.object
        {
            if *ns || *pid != self.pid || !matches!(raw, "uid_map" | "gid_map" | "setgroups") {
                return Err(-ENOENT);
            }
            let tail = alloc::format!("self/{raw}");
            if !self.vfs.proc_child_visible(root, &tail) {
                return Err(-ENOENT);
            }
            return self.open_path_mode(&alloc::format!("/proc/{tail}"), flags, mode);
        }
        if flags & O_PATH != 0
            && let Some(pin) = self.at_pin(dirfd, raw).cloned()
        {
            if let Some(result) = self.open_proc_dir(&pin, raw, flags) {
                return result;
            }
            let opened = self
                .vfs
                .open_at_directory(&pin, raw, flags & O_NOFOLLOW == 0)
                .map_err(|e| e.to_errno())?;
            return self.install_path_fd(opened, flags);
        }
        if flags & (O_PATH | O_TMPFILE_BIT) == 0
            && let Some(FdEntry::File { path, .. }) = self.fd_entry(dirfd as i32 as usize)
        {
            let norm = self
                .vfs
                .resolve_dirfd_path(path, raw, flags & O_NOFOLLOW == 0)
                .map_err(|e| e.to_errno())?;
            return self.open_resolved(norm, flags, mode);
        }
        let base = self.rename_base(dirfd, raw)?;
        if raw.is_empty() {
            return Err(-2); // ENOENT
        }
        // Keep the raw suffix: folding here can truncate or create a different
        // file before the VFS has checked a missing or non-directory prefix.
        self.open_path_mode(&alloc::format!("{base}/{raw}"), flags, mode)
    }

    /// chmod(2)/fchmodat(2)/fchmodat2(2). Every task is root (CAP_FOWNER),
    /// so no ownership check; bits outside 07777 are ignored like Linux.
    fn sys_fchmodat(&mut self, dirfd: i64, path_ptr: u64, mode: u64, flags: u64) -> i64 {
        const AT_EMPTY_PATH: u64 = 0x1000;
        if flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH) != 0 {
            return -EINVAL;
        }
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if raw.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return self.sys_fchmod(dirfd as u64, mode);
        }
        let raw = match self.at_path(dirfd, raw) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.chmod_path(&raw, mode)
    }

    fn sys_fchmod(&mut self, fd: u64, mode: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        match self.fds.get(fd as usize) {
            Some(Some(FdEntry::File { path, .. })) => {
                let path = path.clone();
                self.chmod_path(&path, mode)
            }
            // Pipes, sockets, console: Linux changes the anonymous inode.
            Some(Some(_)) => 0,
            _ => -EBADF,
        }
    }

    fn chmod_path(&mut self, raw: &str, mode: u64) -> i64 {
        self.vfs
            .chmod(&self.cwd, raw, (mode & 0o7777) as u16)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn at_pin(&self, dirfd: i64, raw: &str) -> Option<&crate::vfs::DirectoryPin> {
        if raw.starts_with('/') {
            return None;
        }
        let FdEntry::Path(d) = self.fd_entry(dirfd as i32 as usize)? else {
            return None;
        };
        match &d.object {
            PathObject::Directory(pin) => Some(pin),
            _ => None,
        }
    }

    fn sys_mkdirat(&mut self, dirfd: i64, path_ptr: u64, mode: u64) -> i64 {
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(raw) => raw,
            Err(e) => return e,
        };
        self.mkdir_at_raw(dirfd, raw, mode)
    }

    fn mkdir_at_raw(&mut self, dirfd: i64, raw: String, mode: u64) -> i64 {
        if raw.is_empty() {
            return -ENOENT;
        }
        let mode = (mode & 0o7777 & !0o022) as u16;
        if let Some(pin) = self.at_pin(dirfd, &raw) {
            return self
                .vfs
                .mutate_at_directory(pin, &raw, crate::vfs::DirectoryMutation::Mkdir(mode))
                .map(|()| 0)
                .unwrap_or_else(|e| e.to_errno());
        }
        let raw = match self.at_path(dirfd, raw) {
            Ok(s) => s,
            Err(e) => return e,
        };
        self.vfs
            .mkdir_mode(&self.cwd, &raw, mode)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn sys_unlinkat(&mut self, dirfd: i64, path_ptr: u64, flags: u64) -> i64 {
        if flags != 0 && flags != 512 {
            return -EINVAL;
        }
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if raw.is_empty() {
            return -2;
        }
        if let Some(pin) = self.at_pin(dirfd, &raw) {
            let op = crate::vfs::DirectoryMutation::Unlink(flags == 512);
            return self
                .vfs
                .mutate_at_directory(pin, &raw, op)
                .map_or_else(|e| e.to_errno(), |()| 0);
        }
        let base = match self.rename_base(dirfd, &raw) {
            Ok(p) => String::from(p),
            Err(e) => return e,
        };

        let result = if flags == 512 {
            self.vfs.rmdir(&base, &raw)
        } else {
            self.vfs.unlink(&base, &raw)
        };
        result.map(|()| 0).unwrap_or_else(|e| e.to_errno())
    }

    fn sys_pipe2(&mut self, fds_ptr: u64, flags: u64) -> i64 {
        // Linux pipe2 flags: O_CLOEXEC, O_NONBLOCK, O_DIRECT (packet mode,
        // accepted; stream semantics are a valid subset for 1-write reads).
        if flags & !(O_CLOEXEC | O_NONBLOCK_FLAG | O_DIRECT_FLAG) != 0 {
            return -EINVAL;
        }
        if fds_ptr == 0 {
            return -EFAULT;
        }
        let (rfd, wfd) = match self.create_pipe() {
            Ok(pair) => pair,
            Err(e) => return e,
        };
        self.set_cloexec(rfd, flags & O_CLOEXEC != 0);
        self.set_cloexec(wfd, flags & O_CLOEXEC != 0);
        if flags & O_NONBLOCK_FLAG != 0 {
            let _ = self.set_pipe_nonblocking(rfd, true);
            let _ = self.set_pipe_nonblocking(wfd, true);
        }
        let mut bytes = [0u8; 8];
        bytes[0..4].copy_from_slice(&(rfd as i32).to_le_bytes());
        bytes[4..8].copy_from_slice(&(wfd as i32).to_le_bytes());
        if let Err(e) = self.copy_out(fds_ptr, &bytes) {
            let _ = self.close_fd(rfd);
            let _ = self.close_fd(wfd);
            return e;
        }
        0
    }

    fn sys_brk(&mut self, addr: u64) -> i64 {
        let mut mm = self.mm();
        if addr == 0 || addr < USER_BRK_BASE {
            return mm.brk_cur as i64;
        }
        // Keep the brk arena below mmap allocations. Invalid
        // requests return the unchanged break, as required by the raw Linux ABI.
        if addr > USER_MMAP_BASE {
            return mm.brk_cur as i64;
        }
        let old_end = (mm.brk_cur + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let new_end = (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        // An unusual ELF or MAP_FIXED mapping can occupy the heap window.
        // Never replace its PTEs while extending the break.
        if (old_end..new_end)
            .step_by(PAGE_SIZE as usize)
            .any(|p| paging::translate(p).is_some() || mm.vmas.find(p).is_some())
        {
            return mm.brk_cur as i64;
        }
        let mut page = old_end;
        while page < new_end {
            // Charged: at memory.max brk fails (glibc reports ENOMEM).
            let Ok(frame) = alloc_frame_reclaim() else {
                return mm.brk_cur as i64;
            };
            // map_4k consumes the frame and frees it on error.
            if paging::map_4k(page, frame, PageFlags::USER_RW).is_err() {
                return mm.brk_cur as i64;
            }
            page += PAGE_SIZE;
        }
        mm.brk_cur = addr;
        mm.brk_cur as i64
    }

    fn sys_mmap(&mut self, addr: u64, len: u64, prot: u64, flags: u64, fd: i64, off: u64) -> i64 {
        const MAP_FIXED: u64 = 0x10;
        const PROT_WRITE: u64 = 0x2;
        const PROT_EXEC: u64 = 0x4;
        // x86 sys_mmap checks the offset alignment, then ksys_mmap_pgoff
        // looks the fd up (EBADF) before do_mmap validates len/prot/flags.
        if off % PAGE_SIZE == 0
            && flags & MAP_ANONYMOUS == 0
            && (fd < 0 || !matches!(self.fds.get(fd as usize), Some(Some(_))))
        {
            return -EBADF;
        }
        if len == 0 {
            return -EINVAL;
        }
        if prot & !7 != 0 {
            return -EINVAL;
        }
        if prot & 6 == 6 {
            return -13;
        } // scoped W^X policy: EACCES
        if off % PAGE_SIZE != 0 {
            return -EINVAL;
        }
        let Some(rounded_len) = len.checked_add(PAGE_SIZE - 1).map(|n| n & !(PAGE_SIZE - 1)) else {
            return -ENOMEM;
        };
        // Linux (`file_mmap_ok`): a file mapping whose end offset passes the
        // largest file offset (`MAX_LFS_FILESIZE`) is -EOVERFLOW. Byte
        // offsets past it also overflowed the fault path's arithmetic.
        if flags & MAP_ANONYMOUS == 0
            && off
                .checked_add(rounded_len)
                .is_none_or(|e| e > i64::MAX as u64)
        {
            return -EOVERFLOW;
        }
        if let Err(e) = argcheck::mmap_type(flags) {
            return e;
        }
        // MAP_FIXED_NOREPLACE places exactly at `addr` like MAP_FIXED but
        // fails with EEXIST instead of replacing an existing mapping.
        let noreplace = flags & MAP_FIXED_NOREPLACE != 0;
        let fixed = flags & MAP_FIXED != 0 || noreplace;
        #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
        if fixed
            && addr < crate::elf::USER_STACK_TOP
            && addr.saturating_add(len) > crate::elf::USER_STACK_TOP - crate::elf::USER_STACK_LIMIT
        {
            hal::kprintln!(
                "[jcode-diag] pid={} mmap FIXED stack window addr={:#x} len={:#x} prot={} flags={:#x}",
                self.pid,
                addr,
                len,
                prot,
                flags
            );
        }
        if fixed
            && (addr % PAGE_SIZE != 0 || !uaccess::is_valid_user_range(addr, rounded_len as usize))
        {
            return -EINVAL;
        }
        if !fixed && !uaccess::is_valid_user_range(self.mm().mmap_next, rounded_len as usize) {
            return -ENOMEM;
        }
        let is_anon = (flags & MAP_ANONYMOUS) != 0;
        // Writable MAP_SHARED of a file: the inode's shared page object
        // (`shm_file`). A read-only shared map joins a live object too, so it
        // sees stores made through other mappings.
        let mut file_shm = None;
        if !is_anon && flags & 1 != 0 {
            let Some(Some(FdEntry::File { path, writable, .. })) = self.fds.get(fd as usize) else {
                return -EBADF;
            };
            let (path, writable) = (path.clone(), *writable);
            if prot & 2 != 0 {
                // do_mmap: a writable shared map of a file not open for
                // write is EACCES, checked before the filesystem's mmap op.
                if !writable {
                    return -13;
                }
                if !path.starts_with(crate::vfs::HANDLE_PREFIX) {
                    return -19; // ENODEV: not a regular file of the VFS
                }

                // Charge the payload now: writeback can then never fail.
                if shm_file::materialize(&self.vfs, &path).is_err() {
                    return -ENOMEM;
                }
                file_shm = shm_file::get_or_create(&self.vfs, &path);
                if file_shm.is_none() {
                    return -19;
                }
            } else if let Some(o) = shm_file::lookup(&self.vfs, &path) {
                file_shm = Some(o);
            }
        }
        let (file_data, file_path) = if !is_anon {
            let Some(Some(FdEntry::File { path, .. })) = self.fds.get(fd as usize) else {
                return -EBADF;
            };
            match self.file_data("/", path) {
                // VMAs (maps, images) record the name, not the fd handle.
                Ok(d) => (Some(d), Some(Arc::from(self.fd_name(path).0.as_str()))),
                Err(e) => return e.to_errno(),
            }
        } else {
            (None, None)
        };

        // Enforce W^X: never map both writable and executable.
        // PROT_NONE: a VMA with no hardware flags; resolve_fault denies it.
        let page_flags = if prot == 0 {
            PROT_NONE_FLAGS
        } else if (prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) == 0 {
            PageFlags::USER_RX
        } else if prot == 1 && !is_anon {
            PageFlags::USER_RO
        } else {
            PageFlags::USER_RW
        };

        let pages = rounded_len / PAGE_SIZE;
        // MAP_FIXED replaces what it overlaps, as munmap would: shared file
        // stores there reach their file first.
        if fixed && !noreplace && addr % PAGE_SIZE == 0 {
            self.writeback_shared_files(addr, addr.saturating_add(rounded_len));
        }
        let mut mm = self.mm();
        let base = if fixed && addr != 0 && (addr % PAGE_SIZE) == 0 {
            addr
        } else {
            let b = mm.mmap_next;
            mm.mmap_next = b + pages * PAGE_SIZE;
            b
        };
        let end = base + pages * PAGE_SIZE;
        if noreplace && mm.vmas.overlaps(base, end) {
            return -17; // EEXIST
        }
        // If MAP_FIXED overlays a small previously-faulted region (e.g. .bss over .data),
        // unmap any already-present pages so #PF faults in the new VMA cleanly.
        if (flags & MAP_FIXED) != 0 && pages <= 512 {
            for i in 0..pages {
                if let Some(old) = paging::unmap_owned_4k(base + i * PAGE_SIZE) {
                    mm::dealloc_frame(old);
                }
            }
        }
        // MAP_SHARED|MAP_ANONYMOUS: one shmem object, page index from offset 0.
        // Its PROT_READ is really read-only (shared with other processes).
        let anon_shm = file_shm.is_none() && is_anon && flags & 1 != 0;
        let shm = file_shm.or_else(|| anon_shm.then(|| Arc::new(shm_anon::ShmObject::new())));
        let (page_flags, off) = if shm.is_some() {
            let f = if prot == 1 {
                PageFlags::USER_RO
            } else {
                page_flags
            };
            (f, if anon_shm { 0 } else { off })
        } else {
            (page_flags, off)
        };
        mm.vmas.insert(Vma {
            start: base,
            end,
            flags: page_flags,
            file_data,
            file_off: off,
            file_path,
            shared: flags & 1 != 0,
            shm,
        });
        base as i64
    }

    /// Is every page of `[start, end)` part of this address space (Linux:
    /// covered by VMAs)? rk keeps no VMA for eagerly mapped ELF pages, so a
    /// present leaf, the brk heap and the stack window count too. VMA, heap
    /// and stack spans are skipped whole, so huge reservations stay O(VMAs).
    fn range_is_mapped(&self, start: u64, end: u64) -> bool {
        let mm = self.mm();
        let mut p = start;
        while p < end {
            let span_end = mm
                .vmas
                .find(p)
                .map(|v| v.end)
                .or_else(|| {
                    (USER_BRK_BASE..mm.brk_cur)
                        .contains(&p)
                        .then_some(mm.brk_cur)
                })
                .or_else(|| {
                    (STACK_GROWTH.start..crate::elf::USER_STACK_TOP)
                        .contains(&p)
                        .then_some(crate::elf::USER_STACK_TOP)
                });
            match span_end {
                Some(e) => p = e.next_multiple_of(PAGE_SIZE),
                None if paging::translate(p).is_some() => p += PAGE_SIZE,
                None => return false,
            }
        }
        true
    }

    fn sys_mprotect(&mut self, addr: u64, len: u64, prot: u64) -> i64 {
        const PROT_WRITE: u64 = 0x2;
        const PROT_EXEC: u64 = 0x4;
        if addr % PAGE_SIZE != 0 || prot & !7 != 0 {
            return -EINVAL;
        }
        if prot & 6 == 6 {
            return -13;
        }
        if !uaccess::is_valid_user_range(addr, len as usize) {
            return -ENOMEM;
        }
        if len == 0 {
            return 0;
        }
        // Linux `do_mprotect_pkey`: ENOMEM if any page of the range is not
        // mapped (no VMA, no leaf, outside the brk heap and stack window).
        let first = addr;
        let last = (addr.saturating_add(len).saturating_add(PAGE_SIZE - 1)) & !(PAGE_SIZE - 1);
        if !self.range_is_mapped(first, last) {
            return -ENOMEM;
        }
        #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
        if addr < crate::elf::USER_STACK_TOP
            && addr.saturating_add(len) > crate::elf::USER_STACK_TOP - crate::elf::USER_STACK_LIMIT
        {
            hal::kprintln!(
                "[jcode-diag] pid={} mprotect stack window addr={:#x} len={:#x} prot={}",
                self.pid,
                addr,
                len,
                prot
            );
        }
        // PROT_READ/PROT_NONE stay read-only: mapping them writable broke
        // CAS sharing (an eager 4 KiB copy per shared page, e.g. ld.so RELRO).
        let new_flags = if prot == 0 {
            PROT_NONE_FLAGS
        } else if (prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) == 0 {
            PageFlags::USER_RX
        } else if prot & PROT_WRITE == 0 {
            PageFlags::USER_RO
        } else {
            PageFlags::USER_RW
        };
        let start = addr & !(PAGE_SIZE - 1);
        let end = (addr.saturating_add(len).saturating_add(PAGE_SIZE - 1)) & !(PAGE_SIZE - 1);
        // PROT_NONE: present leaves become non-present `USER_NONE` leaves that
        // keep their frame (data survives a later mprotect back), so every
        // user access and usercopy faults.
        // ENOMEM (unsharing lazily shared page tables): no leaf and no VMA
        // changed.
        if let Err(e) = paging::try_protect_range(
            start,
            (end - start) / PAGE_SIZE,
            if prot == 0 {
                PageFlags::USER_NONE
            } else {
                new_flags
            },
            |page, frame| {
                // Break sharing: never make a cross-tenant cache frame writable.
                if let Ok(private) = alloc_frame_reclaim() {
                    if mm::copy_frame(&private, frame).is_ok() {
                        let _ = paging::map_4k(page, private, new_flags);
                    } else {
                        mm::dealloc_frame(private);
                    }
                }
            },
        ) {
            return e;
        }
        // Split the VMAs straddling the edges; the pieces inside take the
        // new protection (O(log n) to find them).
        self.mm()
            .vmas
            .update_range(start, end, |v| v.flags = new_flags);
        0
    }

    /// `mremap` without `MREMAP_FIXED`: shrink in place, or (with
    /// `MREMAP_MAYMOVE`) move to a fresh anonymous RW mapping that keeps the
    /// old contents. glibc `realloc` relies on the copy for large blocks.
    fn sys_mremap(&mut self, old: u64, old_len: u64, new_len: u64, flags: u64) -> i64 {
        const MREMAP_MAYMOVE: u64 = 1;
        if old % PAGE_SIZE != 0 || new_len == 0 || flags & !MREMAP_MAYMOVE != 0 {
            return -EINVAL;
        }
        let round = |n: u64| n.checked_add(PAGE_SIZE - 1).map(|n| n & !(PAGE_SIZE - 1));
        let (Some(old_len), Some(new_len)) = (round(old_len), round(new_len)) else {
            return -EINVAL;
        };
        if old_len == 0 || !uaccess::is_valid_user_range(old, old_len as usize) {
            return -EINVAL;
        }
        // Linux: the old range must be mapped (one VMA there; contiguous
        // VMAs here) or it is -EFAULT. Without this a huge unmapped range
        // walked page by page below (a fuzz-found multi-second hang).
        let end = old + old_len;
        let mut cur = old;
        while cur < end {
            let hit = self.mm().vmas.find(cur).map(|v| v.end);
            match hit {
                Some(e) => cur = e,
                None => return -EFAULT,
            }
        }
        if new_len <= old_len {
            if new_len < old_len {
                let r = self.sys_munmap(old + new_len, old_len - new_len);
                if r < 0 {
                    return r;
                }
            }
            return old as i64;
        }
        if flags & MREMAP_MAYMOVE == 0 {
            return -ENOMEM;
        }
        let new = self.sys_mmap(0, new_len, 3, MAP_ANONYMOUS | 2, -1, 0);
        if new < 0 {
            return new;
        }
        let new = new as u64;
        // Anonymous source: move the PTEs like Linux (no copy, no faults).
        let file_backed = self
            .mm()
            .vmas
            .overlapping(old, old + old_len)
            .iter()
            .any(|v| v.file_data.is_some());
        if !file_backed && paging::move_range(old, new, old_len / PAGE_SIZE).is_ok() {
            let _ = self.sys_munmap(old, old_len);
            return new as i64;
        }
        let mut page = alloc::vec![0u8; PAGE_SIZE as usize];
        let mut off = 0;
        while off < old_len {
            let src = old + off;
            let file_backed = self
                .mm()
                .vmas
                .find(src)
                .is_some_and(|v| v.file_data.is_some());
            if paging::translate(src).is_none() && file_backed {
                // A file page that cannot be faulted in must not read back
                // as zeros: fail the move (ENOMEM at memory.max).
                let oom = self.fault_in_range(src, PAGE_SIZE as usize);
                if oom || paging::translate(src).is_none() {
                    let _ = self.sys_munmap(new, new_len);
                    return if oom { -ENOMEM } else { -EFAULT };
                }
            }
            // Untouched anonymous pages read as zero, as the new mapping does.
            if paging::translate(src).is_some() {
                if let Err(e) = self
                    .copy_in(src, &mut page)
                    .and_then(|_| self.copy_out(new + off, &page))
                {
                    let _ = self.sys_munmap(new, new_len);
                    return e;
                }
            }
            off += PAGE_SIZE;
        }
        let _ = self.sys_munmap(old, old_len);
        new as i64
    }

    fn sys_munmap(&mut self, addr: u64, len: u64) -> i64 {
        if addr % PAGE_SIZE != 0 || len == 0 || !uaccess::is_valid_user_range(addr, len as usize) {
            return -EINVAL;
        }
        let Some(pages) = len.checked_add(PAGE_SIZE - 1).map(|n| n / PAGE_SIZE) else {
            return -EINVAL;
        };
        // ENOMEM (unsharing a lazily shared boundary page table): nothing
        // unmapped and the VMAs kept, so the range stays fully mapped.
        if let Err(e) = paging::try_unmap_owned_range(addr, pages, mm::dealloc_frame) {
            return e;
        }
        self.drop_vmas(addr, addr + pages * PAGE_SIZE);
        0
    }

    /// `(start, end, flags)` of the VMAs meeting `[lo, hi)` (boot self-tests).
    pub(crate) fn vma_spans(&self, lo: u64, hi: u64) -> Vec<(u64, u64, u64)> {
        self.mm()
            .vmas
            .overlapping(lo, hi)
            .iter()
            .map(|v| (v.start, v.end, v.flags.0))
            .collect()
    }

    /// Write back every shared file object mapped in `[start, end)` (munmap,
    /// msync, exit, exec): their stores become the VFS payload.
    pub(crate) fn writeback_shared_files(&self, start: u64, end: u64) {
        let mut done: Vec<Arc<shm_anon::ShmObject>> = Vec::new();
        for v in self.mm().vmas.overlapping(start, end) {
            if let Some(o) = v.shm.as_ref().filter(|o| o.file.is_some()) {
                if !done.iter().any(|d| Arc::ptr_eq(d, o)) {
                    done.push(o.clone());
                }
            }
        }
        // Outside the mm lock: writeback takes VFS locks.
        for o in done {
            shm_file::writeback_dirty(self, &o);
        }
    }

    /// After a truncate of `o`'s file: pages wholly past the new EOF leave
    /// every mapping (later access is SIGBUS), the rest re-read the file.
    /// Phase A of the truncate's zap (K-b3), before the file changes: the
    /// page tables of every mapping past the new EOF are made private, so
    /// the zap after the truncate needs no frame. `false`: no frame, the
    /// caller fails with ENOMEM and nothing (file, mappings) changed.
    fn shm_prepare_truncate(&self, o: &Arc<shm_anon::ShmObject>, new_len: usize) -> bool {
        let first = new_len.div_ceil(PAGE_SIZE as usize) as u64;
        !o.has_from(first) || tasks::shm_prepare_zap(self, o, first, u64::MAX)
    }

    fn shm_after_truncate(&self, o: &Arc<shm_anon::ShmObject>) {
        let len = o.file_data().map_or(0, |d| d.len());
        let first = len.div_ceil(PAGE_SIZE as usize) as u64;
        if o.has_from(first) {
            tasks::shm_truncate_mappers(self, o, first);
        }
        o.refresh(0, usize::MAX);
    }

    /// `msync(2)`: v1 writes back synchronously for MS_ASYNC too.
    fn sys_msync(&mut self, addr: u64, len: u64, flags: u64) -> i64 {
        const MS_ASYNC: u64 = 1;
        const MS_INVALIDATE: u64 = 2;
        const MS_SYNC: u64 = 4;
        if addr % PAGE_SIZE != 0
            || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
            || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
        {
            return -EINVAL;
        }
        let Some(end) = len
            .checked_add(PAGE_SIZE - 1)
            .map(|n| n & !(PAGE_SIZE - 1))
            .and_then(|n| addr.checked_add(n))
        else {
            return -ENOMEM;
        };
        if !uaccess::is_valid_user_range(addr, (end - addr) as usize)
            || !self.range_is_mapped(addr, end)
        {
            return -ENOMEM;
        }
        self.writeback_shared_files(addr, end);
        0
    }

    /// Remove `[start, end)` from the VMA list, trimming or splitting
    /// partially covered VMAs, so later faults there SIGSEGV (Linux) and the
    /// unmapped file's `FileRef` is released.
    fn drop_vmas(&mut self, start: u64, end: u64) {
        self.writeback_shared_files(start, end);
        self.mm().vmas.carve(start, end);
    }

    /// `madvise(2)`. Pure hints succeed. `MADV_DONTNEED` keeps Linux's
    /// zero-fill/refault guarantee: VMA-backed pages are dropped (the next
    /// fault re-demand-pages zeroes or file data), eagerly mapped pages
    /// (brk/ELF bss) are zeroed in place. Unmapped holes give ENOMEM.
    fn sys_madvise(&mut self, addr: u64, len: u64, advice: u64) -> i64 {
        const MADV_DONTNEED: u64 = 4;
        const MADV_POPULATE_READ: u64 = 22;
        const MADV_POPULATE_WRITE: u64 = 23;
        if addr % PAGE_SIZE != 0 {
            return -EINVAL;
        }
        let Some(end) = len
            .checked_add(PAGE_SIZE - 1)
            .map(|n| n & !(PAGE_SIZE - 1))
            .and_then(|n| addr.checked_add(n))
        else {
            return -EINVAL;
        };
        if end > uaccess::USER_MAX {
            // Linux: a valid advice on a range past TASK_SIZE finds no VMA
            // (ENOMEM); an unknown advice is still EINVAL first.
            return match advice {
                0..=4 | 8 | 10..=17 | 19..=23 if end != addr => -ENOMEM,
                0..=4 | 8 | 10..=17 | 19..=23 => 0,
                _ => -EINVAL,
            };
        }
        match advice {
            // NORMAL RANDOM SEQUENTIAL WILLNEED FREE DONTFORK DOFORK MERGEABLE
            // UNMERGEABLE HUGEPAGE NOHUGEPAGE DONTDUMP DODUMP KEEPONFORK COLD
            // PAGEOUT. MADV_FREE may legally keep contents.
            0..=3 | 8 | 10..=17 | 19..=21 => {}
            MADV_DONTNEED => {}
            MADV_POPULATE_READ | MADV_POPULATE_WRITE => {
                return self.madvise_populate(addr, end, advice == MADV_POPULATE_WRITE);
            }
            _ => return -EINVAL,
        }
        let mut hole = false;
        let mut p = addr;
        while p < end {
            // VMA-backed runs are dropped as one range: absent page-table
            // spans are skipped and the TLB flush is batched (jemalloc purges
            // multi-MiB extents; per-page walks + flushes made this O(len)).
            if let Some(v) = self.mm().vmas.find(p) {
                let run_end = v.end.min(end);
                if advice == MADV_DONTNEED {
                    if let Err(e) = paging::try_unmap_owned_range(
                        p,
                        (run_end - p) / PAGE_SIZE,
                        mm::dealloc_frame,
                    ) {
                        return e;
                    }
                }
                p = run_end;
                continue;
            }
            // Skip absent page-table subtrees in one step: walking a huge
            // unmapped range page by page was a P3.1 fuzz-found DoS
            // (madvise(0, 128 TiB) spun for hours). Unmapped => ENOMEM.
            let skip = paging::absent_span_pages(p);
            if skip > 0 {
                hole = true;
                let next_vma = self
                    .mm()
                    .vmas
                    .iter()
                    .map(|v| v.start)
                    .filter(|&s| s > p)
                    .min();
                p = p
                    .saturating_add(skip.saturating_mul(PAGE_SIZE))
                    .min(end)
                    .min(next_vma.unwrap_or(u64::MAX));
                continue;
            }
            if advice == MADV_DONTNEED {
                if paging::translate(p).is_some() {
                    let _ = self.copy_out(p, &[0u8; PAGE_SIZE as usize]);
                } else {
                    hole = true;
                }
            } else if paging::translate(p).is_none() {
                hole = true;
            }
            p += PAGE_SIZE;
        }
        if hole { -ENOMEM } else { 0 }
    }

    /// `MADV_POPULATE_READ`/`MADV_POPULATE_WRITE` (Linux 5.14): prefault
    /// `[addr, end)` in one syscall, the Linux-ABI form of the side door's
    /// `batch_map` (n frames, no TLB flush, no per-page trap). Linux errnos
    /// (checked natively on Linux 7.2, `syscall_accept.c`): a hole is
    /// `ENOMEM`; `PROT_NONE`, or WRITE on a read-only mapping, is `EINVAL`
    /// (`check_vma_flags`); a fault that would `SIGBUS` (file past EOF) is
    /// `EFAULT`; the memcg limit is `ENOMEM`. Pages before the failing one
    /// stay populated, as in Linux.
    fn madvise_populate(&mut self, addr: u64, end: u64, write: bool) -> i64 {
        use crate::stats::Fault;
        let mut p = addr;
        while p < end {
            // The mm guard covers only the VMA checks: resolve_fault takes it.
            let shm = {
                let mm = self.mm();
                let Some(v) = mm.vmas.find(p) else {
                    return -ENOMEM;
                };
                let f = v.flags.0;
                if f & paging::FLAG_PRESENT == 0 || (write && f & paging::FLAG_WRITABLE == 0) {
                    return -EINVAL;
                }
                let shm = v.shm.is_some();
                // A file page wholly past EOF would SIGBUS on access (shared
                // objects are checked in resolve_fault): EFAULT, as in Linux.
                if !shm {
                    if let Some(d) = v.file_data.as_ref() {
                        let off = v.file_off.saturating_add(p - v.start);
                        if off >= (d.len() as u64).next_multiple_of(PAGE_SIZE) {
                            return -EFAULT;
                        }
                    }
                }
                shm
            };
            // Spectre v1: the VMA bounds/permission checks gate the fault-in.
            let _ = hal::nospec::barrier();
            let (ok, kind) = if paging::translate(p).is_none() {
                resolve_fault(self, p, false, write)
            } else if write {
                match paging::cow_fault(p) {
                    paging::CowFault::Resolved => (true, Fault::ForkCow),
                    paging::CowFault::OverLimit => (false, Fault::MemcgOom),
                    paging::CowFault::NoMemory => (false, Fault::Failed),
                    // A write-protected MAP_SHARED page held by a snapshot.
                    paging::CowFault::NotCow if shm => resolve_fault(self, p, false, true),
                    paging::CowFault::NotCow => (true, Fault::Anon),
                }
            } else {
                (true, Fault::Anon)
            };
            if !ok {
                let sigbus = self
                    .fault_sigbus
                    .swap(false, core::sync::atomic::Ordering::Relaxed);
                return if !sigbus && kind == Fault::MemcgOom {
                    -ENOMEM
                } else {
                    -EFAULT
                };
            }
            p += PAGE_SIZE;
        }
        0
    }

    fn sys_writev(&mut self, fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        self.writev_current(fd, iov_ptr, iovcnt, false)
    }

    fn writev_current(&mut self, fd: u64, iov_ptr: u64, iovcnt: u64, append: bool) -> i64 {
        let count = match argcheck::iovcnt(iovcnt) {
            Ok(n) => n,
            Err(e) => return e,
        };
        if let Some(FdEntry::File {
            path,
            offset,
            writable,
        }) = self.fd_entry(fd as usize).cloned()
        {
            if !writable {
                return -EBADF;
            }
            let iovs = (0..count).map(|i| {
                let mut raw = [0; 16];
                self.copy_in(iov_ptr.checked_add(i as u64 * 16).ok_or(-EFAULT)?, &mut raw)?;
                Ok((decode::u64_at(&raw, 0), decode::u64_at(&raw, 8)))
            });
            let bytes = gather_write_prefix(iovs, |at, dst| self.copy_in(at, dst));
            return self.publish_writev(&path, &offset, None, append, bytes);
        }
        let mut total = 0i64;
        for i in 0..count {
            let mut iov = [0u8; 16];
            if let Err(e) = self.copy_in(iov_ptr + (i as u64) * 16, &mut iov) {
                return if total > 0 { total } else { e };
            }
            let base = decode::u64_at(&iov, 0);
            let len = decode::u64_at(&iov, 8);
            if len == 0 {
                continue;
            }
            let n = self.sys_write(fd, base, len);
            if n < 0 {
                return if total > 0 { total } else { n };
            }
            total += n;
        }
        total
    }

    fn sys_arch_prctl(&self, code: u64, addr: u64) -> i64 {
        match code {
            ARCH_SET_FS => {
                if addr >= uaccess::USER_MAX {
                    return -1;
                } // EPERM, not a noncanonical WRMSR
                syscall::write_fs_base(addr);
                0
            }
            // Same policy as FS (hal rejects kernel/noncanonical -> EPERM).
            ARCH_SET_GS => {
                if syscall::write_gs_base(addr) {
                    0
                } else {
                    -1
                }
            }
            ARCH_GET_FS | ARCH_GET_GS => {
                let v = if code == ARCH_GET_FS {
                    syscall::get_fs_base()
                } else {
                    syscall::get_gs_base()
                };
                match self.copy_out(addr, &v.to_le_bytes()) {
                    Ok(()) => 0,
                    Err(e) => e,
                }
            }
            // ARCH_SHSTK_LOCK (0x5003): Linux records the locked feature
            // bits before any CPU-support check and always succeeds.
            // ARCH_SHSTK_UNLOCK (0x5004) is ptrace-only: EINVAL for self.
            // (No feature can be enabled here, so locked bits never matter.)
            0x5003 => 0,
            // ARCH_SHSTK_ENABLE / DISABLE (shstk_prctl): one feature at a
            // time, SHSTK (1) or WRSS (2) reach the CPU-support check
            // (EOPNOTSUPP: no user shadow stacks); anything else EINVAL.
            0x5001 | 0x5002 => {
                if addr.count_ones() == 1 && addr & 3 != 0 {
                    -95 // EOPNOTSUPP
                } else {
                    -EINVAL
                }
            }
            // ARCH_SHSTK_STATUS: no shadow-stack features enabled.
            0x5005 => match self.copy_out(addr, &0u64.to_le_bytes()) {
                Ok(()) => 0,
                Err(e) => e,
            },
            _ => -EINVAL,
        }
    }

    fn sys_clock_gettime(&self, clk: u64, tp_ptr: u64) -> i64 {
        let Some(base) = crate::clock::base_of(clk) else {
            return -EINVAL;
        };
        let ns = match base {
            crate::clock::Base::Real => realtime_ns(),
            crate::clock::Base::Mono
                if matches!(
                    clk,
                    crate::clock::CLOCK_BOOTTIME | crate::clock::CLOCK_BOOTTIME_ALARM
                ) =>
            {
                crate::clock_resync::guest_boot(mono_ns(), self.boot_lag)
            }
            crate::clock::Base::Mono => mono_ns().wrapping_sub(self.mono_lag),
            crate::clock::Base::Cpu => tasks::lease::process_cpu_ns(self.pid),
        };
        self.copy_out(tp_ptr, &crate::clock::timespec(ns))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `gettimeofday(2)`: `struct timeval` (microseconds) of `CLOCK_REALTIME`.
    /// The obsolete `tz` argument is ignored, as Linux does for a NULL `tz`.
    fn sys_gettimeofday(&self, tv_ptr: u64) -> i64 {
        if tv_ptr == 0 {
            return 0;
        }
        self.copy_out(tv_ptr, &crate::clock::timeval(realtime_ns()))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `time(2)`: `CLOCK_REALTIME` seconds.
    fn sys_time(&self, tloc: u64) -> i64 {
        let secs = (realtime_ns() / 1_000_000_000) as i64;
        if tloc != 0 {
            if let Err(e) = self.copy_out(tloc, &secs.to_le_bytes()) {
                return e;
            }
        }
        secs
    }

    /// `fsync`/`fdatasync`: ordinary writes already reached the memory-backed
    /// VFS. Flush dirty shared mappings before returning.
    fn sys_fsync(&mut self, fd: u64) -> i64 {
        match self.fds.get(fd as usize) {
            Some(Some(FdEntry::File { path, .. })) => {
                let o = shm_file::lookup(&self.vfs, path);

                if let Some(o) = o {
                    shm_file::writeback_dirty(self, &o);
                }
                0
            }
            Some(Some(_)) => -EINVAL,
            _ => -EBADF,
        }
    }

    fn sys_ftruncate(&mut self, fd: usize, new_len: usize) -> i64 {
        let Some(Some(FdEntry::File { path, writable, .. })) = self.fds.get(fd).cloned() else {
            return -EBADF;
        };
        // Linux: a negative length or a fd not open for writing is EINVAL.
        if (new_len as i64) < 0 || !writable {
            return -EINVAL;
        }
        let shm = shm_file::lookup(&self.vfs, &path);
        if let Some(o) = &shm {
            if !self.shm_prepare_truncate(o, new_len) {
                return -ENOMEM;
            }
            shm_file::writeback_dirty(self, &o);
        }
        let r = self
            .vfs
            .truncate_file("/", &path, new_len)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno());
        if let Some(o) = shm {
            self.shm_after_truncate(&o);
        }
        r
    }

    fn sys_readlinkat(&self, dirfd: i64, path_ptr: u64, buf_ptr: u64, bufsiz: usize) -> i64 {
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if bufsiz as i32 <= 0 {
            return -EINVAL;
        }
        if path.is_empty() {
            if let Some(FdEntry::Path(desc)) = self.fd_entry(dirfd as usize) {
                if let PathObject::Symlink(_, target) = &desc.object {
                    let n = target.len().min(bufsiz);
                    return self
                        .copy_out(buf_ptr, &target[..n])
                        .map(|()| n as i64)
                        .unwrap_or_else(|e| e);
                }
            }
            return -2;
        }
        if let Some(name) = self.own_path_fd_display(dirfd, &path) {
            let n = name.len().min(bufsiz);
            return self
                .copy_out(buf_ptr, &name.as_bytes()[..n])
                .map(|()| n as i64)
                .unwrap_or_else(|e| e);
        }
        let path = match self.at_path(dirfd, path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let fd_link = self.proc_fd_target(&path).map(|t| {
            let (name, deleted) = self.fd_name(&t);
            if deleted {
                alloc::format!("{name} (deleted)")
            } else {
                name
            }
        });
        if path == "/proc/self/exe" || fd_link.is_some() {
            let target = fd_link.as_deref().unwrap_or(&self.exe).as_bytes();
            let n = target.len().min(bufsiz);
            return self
                .copy_out(buf_ptr, &target[..n])
                .map(|()| n as i64)
                .unwrap_or_else(|e| e);
        }
        match self.vfs.readlink(&self.cwd, &path) {
            // Linux truncates silently and does not NUL-terminate.
            Ok(t) => {
                let n = t.len().min(bufsiz);
                return self
                    .copy_out(buf_ptr, &t[..n])
                    .map(|()| n as i64)
                    .unwrap_or_else(|e| e);
            }
            Err(crate::vfs::VfsError::NotFound) => {}
            Err(e) => return e.to_errno(),
        }
        if self.vfs.is_dir(&self.cwd, &path)
            || self.file_data(&self.cwd, &path).is_ok()
            || self.vfs.socket_id(&self.cwd, &path).is_ok()
        {
            -EINVAL // An existing non-symlink is not a missing pathname.
        } else {
            -2
        }
    }

    fn sys_getdents64(&mut self, fd: usize, dirp: u64, count: usize) -> i64 {
        let Some(Some(FdEntry::File {
            path,
            offset,
            writable,
        })) = self.fds.get(fd).cloned()
        else {
            return -EBADF;
        };
        let proc_fd = self.is_proc_fd_dir(&path);
        let entries = if proc_fd {
            self.proc_fd_names()
        } else {
            match self.vfs.list_dir("/", &path) {
                Ok(e) => e,
                Err(e) => return e.to_errno(),
            }
        };
        let _ = writable;
        // Linux lists "." and ".." first; d_ino matches stat's st_ino.
        let total = entries.len() + 2;
        if offset.get() >= total {
            return 0;
        }
        let parent = match path.trim_end_matches('/').rfind('/') {
            Some(0) | None => String::from("/"),
            Some(i) => String::from(&path[..i]),
        };
        let mut out = Vec::new();
        let mut idx = offset.get();
        while idx < total {
            let (name, d_ino, is_dir): (&[u8], u64, bool) = match idx {
                0 => (b".", self.vfs.ino(&path), true),
                1 => (b"..", self.vfs.ino(&parent), true),
                _ => {
                    let n = &entries[idx - 2];
                    let full = if path.ends_with('/') {
                        alloc::format!("{path}{n}")
                    } else {
                        alloc::format!("{path}/{n}")
                    };
                    (n.as_bytes(), self.vfs.ino(&full), self.vfs.is_dir(&path, n))
                }
            };
            // struct linux_dirent64: d_ino(8) + d_off(8) + d_reclen(2) + d_type(1) + name + NUL, 8B aligned
            let reclen = (19 + name.len() + 1 + 7) & !7;
            if out.len() + reclen > count {
                break;
            }
            let d_off = (idx as u64) + 1;
            let d_type: u8 = if is_dir {
                4
            } else if proc_fd {
                10 // DT_LNK: /proc/self/fd/N are magic links
            } else {
                8
            }; // DT_DIR / DT_REG
            out.extend_from_slice(&d_ino.to_le_bytes());
            out.extend_from_slice(&d_off.to_le_bytes());
            out.extend_from_slice(&(reclen as u16).to_le_bytes());
            out.push(d_type);
            out.extend_from_slice(name);
            out.push(0);
            while out.len() % 8 != 0 {
                out.push(0);
            }
            idx += 1;
        }
        if out.is_empty() {
            return -EINVAL;
        }
        if let Err(e) = self.copy_out(dirp, &out) {
            return e;
        }
        offset.set(idx);
        out.len() as i64
    }

    fn sys_getrandom(&mut self, buf_ptr: u64, count: u64) -> i64 {
        let len = (count as usize).min(256);
        let mut storage = crate::rng::SecretBytes([0u8; 256]);
        let kbuf = &mut storage.0[..len];
        if self.rng.fill_bytes(kbuf).is_none() {
            return -EAGAIN;
        }
        self.copy_out(buf_ptr, kbuf)
            .map(|()| len as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_clone(&mut self, flags: u64, child_stack: u64, tls: u64) -> i64 {
        const CLONE_VM: u64 = 0x100;
        const CLONE_SIGHAND: u64 = 0x800;
        const CLONE_THREAD: u64 = 0x0001_0000;
        // Linux copy_process: CLONE_THREAD needs CLONE_SIGHAND, which needs CLONE_VM.
        if (flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0)
            || (flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0)
        {
            return -EINVAL;
        }
        if (flags & CLONE_THREAD) != 0 {
            // A thread-table entry is a task: charge `pids` like
            // `queue_clone_thread` (it was uncharged here, yet released by
            // `extra_threads` at exit, letting a tenant exceed pids.max).
            let tid = match tasks::charge_thread_id() {
                Ok(t) => t as u64,
                Err(e) => return e,
            };
            return self.threads.spawn_thread_as(tid, child_stack, tls) as i64;
        }
        -ENOSYS
    }

    /// FUTEX_REQUEUE (3) / FUTEX_CMP_REQUEUE (4). CMP_REQUEUE fails EAGAIN
    /// unless `*uaddr == val3`. Waiters are woken instead of moved to
    /// `uaddr2`: futex waiters must tolerate spurious wakeups, so waking up
    /// to `val + nr_requeue` is a valid (if eager) requeue, and the return
    /// value (woken + requeued) counts them all.
    fn sys_futex_requeue(&mut self, uaddr: u64, op: u64, val: u64, nr: u64, val3: u64) -> i64 {
        if (val as i32) < 0 || (nr as i32) < 0 {
            return -EINVAL;
        }
        if op & 0x7f == 4 {
            let mut cur = [0u8; 4];
            if let Err(e) = self.copy_in(uaddr, &mut cur) {
                return e;
            }
            if u32::from_le_bytes(cur) != val3 as u32 {
                return -EAGAIN;
            }
        }
        let wake = (val as u32 as u64).saturating_add(nr as u32 as u64);
        self.sys_futex(uaddr, (op & !0x7f) | 1, wake)
    }

    fn sys_futex(&mut self, uaddr: u64, op: u64, val: u64) -> i64 {
        const FUTEX_WAIT: u64 = 0;
        const FUTEX_WAKE: u64 = 1;
        const FUTEX_WAIT_BITSET: u64 = 9;
        const FUTEX_WAKE_BITSET: u64 = 10;
        // Linux: the futex word must be 4-byte aligned (EINVAL).
        if uaddr & 3 != 0 {
            return -EINVAL;
        }
        match op & 0x7f {
            FUTEX_WAIT | FUTEX_WAIT_BITSET => {
                let mut cur = [0u8; 4];
                if let Err(e) = self.copy_in(uaddr, &mut cur) {
                    return e;
                }
                let observed = u32::from_le_bytes(cur);
                if observed != val as u32 {
                    return -EAGAIN;
                }
                0
            }
            FUTEX_WAKE | FUTEX_WAKE_BITSET => {
                let max = val as usize;
                let n = self.threads.futex_wake(uaddr, max);
                let mut n = n + self.wake_parked(uaddr, max.saturating_sub(n));
                // Non-PRIVATE on a MAP_SHARED page: also wake other processes
                // waiting on the same physical word.
                if op & futex_shared::FUTEX_PRIVATE_FLAG == 0 && n < max {
                    if let Some(k) = self.futex_shared_key(uaddr) {
                        n += tasks::futex_wake_shared(k, max - n, self.pid);
                    }
                }
                n as i64
            }
            _ => -ENOSYS,
        }
    }

    /// Linux `get_futex_key` for a non-PRIVATE op: the physical address of
    /// the word when it lies in a `MAP_SHARED` mapping (shared across
    /// processes), else `None` (keyed by `(mm, address)`, like private ops).
    fn futex_shared_key(&self, uaddr: u64) -> Option<u64> {
        let shared = self.mm().vmas.find(uaddr)?.shared;
        if !shared {
            return None;
        }
        paging::translate(uaddr)
    }

    /// Move up to `max` threads parked on `uaddr` back to the run list.
    fn wake_parked(&mut self, uaddr: u64, max: usize) -> usize {
        let mut woken = 0;
        let mut i = 0;
        while i < self.futex_parked.len() && woken < max {
            if self.futex_parked[i].0 == uaddr {
                let (_, _, t) = self.futex_parked.remove(i);
                self.runnable.push_back(t);
                woken += 1;
            } else {
                i += 1;
            }
        }
        woken
    }

    fn sys_eventfd2(&mut self, initval: u64, flags: u64) -> i64 {
        const EFD_SEMAPHORE: u64 = 1;
        const EFD_NONBLOCK: u64 = 0o4000;
        if flags & !(EFD_SEMAPHORE | EFD_NONBLOCK | O_CLOEXEC) != 0 {
            return -EINVAL;
        }
        let Ok(kobj) = KOBJS.charge(1) else {
            return -ENFILE;
        };
        let ev = EventCounter {
            identity: Arc::new(()),
            count: initval & 0xffff_ffff,
            semaphore: flags & EFD_SEMAPHORE != 0,
            nonblocking: flags & EFD_NONBLOCK != 0,
            _kobj: kobj,
        };
        match self.alloc_fd(FdEntry::EventFd(Arc::new(pipe_wake::PipeCell::new(ev)))) {
            Ok(fd) => {
                self.set_cloexec(fd, flags & O_CLOEXEC != 0);
                fd as i64
            }
            Err(e) => e,
        }
    }

    fn sys_prctl(&mut self, option: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
        if let Some(r) = self.sys_prctl_caps(option, a2, a3, a4, a5) {
            return r;
        }
        match prctl::prctl(&mut self.prctl, option, a2, a3, a4, a5) {
            prctl::Op::Ret(v) => v,
            prctl::Op::ReadName(ptr) => {
                // strncpy_from_user of TASK_COMM_LEN - 1 bytes: stop at the
                // first unreadable byte only if no NUL came before it.
                let mut name = [0u8; 16];
                for i in 0..15 {
                    let mut b = [0u8; 1];
                    if let Err(e) = self.copy_in(ptr + i as u64, &mut b) {
                        return e;
                    }
                    name[i] = b[0];
                    if b[0] == 0 {
                        break;
                    }
                }
                self.prctl.set_comm(&name);
                0
            }
            prctl::Op::WriteName(ptr) => {
                let comm = self.prctl.comm;
                self.copy_out(ptr, &comm).map(|()| 0).unwrap_or_else(|e| e)
            }
            prctl::Op::WriteInt(ptr, v) => self
                .copy_out(ptr, &v.to_le_bytes())
                .map(|()| 0)
                .unwrap_or_else(|e| e),
            prctl::Op::SetVmaName { start, name } => {
                let mut b = [0u8; 1];
                if name != 0 {
                    if let Err(e) = self.copy_in(name, &mut b) {
                        return e;
                    }
                }
                if start & 0xfff != 0 { -EINVAL } else { 0 }
            }
        }
    }

    /// `signalfd4(fd, mask, sizemask, flags)`: fd == -1 creates, otherwise
    /// replaces the mask of an existing signalfd (EINVAL if it is not one).
    fn sys_signalfd4(&mut self, fd: u64, mask_ptr: u64, size: u64, flags: u64) -> i64 {
        const SFD_NONBLOCK: u64 = 0o4000;
        if flags & !(O_CLOEXEC | SFD_NONBLOCK) != 0 || size != 8 {
            return -EINVAL;
        }
        let mut m = [0u8; 8];
        if let Err(e) = self.copy_in(mask_ptr, &mut m) {
            return e;
        }
        // SIGKILL and SIGSTOP are silently dropped (Linux).
        let mask = u64::from_le_bytes(m) & !crate::signal::UNBLOCKABLE;
        if fd as i32 != -1 {
            return match self.fds.get(fd as usize).and_then(Option::as_ref) {
                Some(FdEntry::SignalFd(sf)) => {
                    sf.lock().mask = mask;
                    fd as i64
                }
                Some(_) => -EINVAL,
                None => -EBADF,
            };
        }
        let st = SignalFdState {
            mask,
            nonblocking: flags & SFD_NONBLOCK != 0,
        };
        match self.alloc_fd(FdEntry::SignalFd(Arc::new(SpinLock::new(st)))) {
            Ok(fd) => {
                self.set_cloexec(fd, flags & O_CLOEXEC != 0);
                fd as i64
            }
            Err(e) => e,
        }
    }

    fn sys_epoll_create1(&mut self, flags: u64) -> i64 {
        // Linux: EPOLL_CLOEXEC (== O_CLOEXEC) is the only flag.
        if flags & !O_CLOEXEC != 0 {
            return -EINVAL;
        }
        match self.alloc_fd(FdEntry::Epoll(Arc::new(SpinLock::new(Vec::new())))) {
            Ok(fd) => {
                self.set_cloexec(fd, flags & O_CLOEXEC != 0);
                fd as i64
            }
            Err(e) => e,
        }
    }

    fn sys_epoll_ctl(&mut self, epfd: usize, op: i32, target_fd: i32, event_ptr: u64) -> i64 {
        const EPOLL_CTL_ADD: i32 = 1;
        const EPOLL_CTL_DEL: i32 = 2;
        const EPOLL_CTL_MOD: i32 = 3;
        const ENOENT: i64 = 2;
        const EEXIST: i64 = 17;
        let list = match self.fds.get(epfd) {
            Some(Some(FdEntry::Epoll(list))) => list,
            // A valid fd that is not an epoll instance: EINVAL.
            Some(Some(_)) => return -EINVAL,
            _ => return -EBADF,
        };
        let list = list.clone();
        if target_fd as usize == epfd {
            return -EINVAL;
        }
        match self.fds.get(target_fd as usize) {
            Some(Some(_)) if op == EPOLL_CTL_DEL => {}
            // Regular files and directories have no f_op->poll: EPERM.
            Some(Some(FdEntry::File { .. })) => return -1,
            Some(Some(_)) => {}
            _ => return -EBADF,
        }
        // Linux x86_64 `struct epoll_event` is packed: events(u32) + data(u64).
        let mut ev = [0u8; 12];
        if op != EPOLL_CTL_DEL {
            if let Err(e) = self.copy_in(event_ptr, &mut ev) {
                return e;
            }
        }
        let events = u32::from_le_bytes([ev[0], ev[1], ev[2], ev[3]]);
        let data = u64::from_le_bytes([ev[4], ev[5], ev[6], ev[7], ev[8], ev[9], ev[10], ev[11]]);
        let mut guard = list.lock();
        let event_identity = self.fds[target_fd as usize]
            .as_ref()
            .and_then(watch_identity);
        let pos = guard.iter().position(|i| {
            i.fd == target_fd
                && identity_matches(i.event_identity.as_ref(), event_identity.as_ref())
        });
        match (op, pos) {
            (EPOLL_CTL_ADD, Some(_)) => -EEXIST,
            (EPOLL_CTL_ADD, None) => {
                if guard.try_reserve(1).is_err() {
                    return -ENOMEM;
                }
                guard.push(EpollItem {
                    event_identity,
                    fd: target_fd,
                    events,
                    data,
                    reported: 0,
                    level: 0,
                });
                0
            }
            (EPOLL_CTL_MOD, Some(i)) => {
                guard[i] = EpollItem {
                    event_identity,
                    fd: target_fd,
                    events,
                    data,
                    reported: 0,
                    level: 0,
                };
                0
            }
            (EPOLL_CTL_DEL, Some(i)) => {
                guard.remove(i);
                0
            }
            (EPOLL_CTL_MOD | EPOLL_CTL_DEL, None) => -ENOENT,
            _ => -EINVAL,
        }
    }

    /// `EAGAIN` on `fd` ends its edge: the next readiness is a new event, as
    /// Linux queues on every wakeup after the caller drained the fd.
    fn epoll_rearm(&self, fd: i32) {
        for e in self.fds.iter() {
            if let Some(FdEntry::Epoll(list)) = e {
                for item in list.lock().iter_mut().filter(|i| match &i.event_identity {
                    Some(id) => self
                        .fds
                        .get(fd as usize)
                        .and_then(Option::as_ref)
                        .and_then(watch_identity)
                        .is_some_and(|x| Arc::ptr_eq(id, &x)),
                    None => i.fd == fd,
                }) {
                    item.reported = 0;
                }
            }
        }
    }

    /// Pending-input amount on `fd` (eventfd count, pipe/socket backlog),
    /// whose growth is a new edge for `EPOLLET`.
    fn fd_level(&self, fd: i32) -> u64 {
        match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(FdEntry::EventFd(ev)) => ev.lock().count,
            Some(FdEntry::PipeRead(p)) => p.lock().data.len() as u64,
            Some(FdEntry::Local(s)) => s.inbox.lock().len() as u64,
            _ => 0,
        }
    }

    fn sys_epoll_wait(&self, epfd: usize, events_ptr: u64, maxevents: usize) -> i64 {
        self.epoll_wait_into(epfd, maxevents, |index, event| {
            self.copy_out(events_ptr + (index as u64) * 12, event)
        })
    }

    fn epoll_wait_into(
        &self,
        epfd: usize,
        maxevents: usize,
        mut emit: impl FnMut(usize, &[u8; 12]) -> Result<(), i64>,
    ) -> i64 {
        const EPOLLERR_HUP: u32 = 0x8 | 0x10;
        const EPOLLET: u32 = 1 << 31;
        const EPOLLONESHOT: u32 = 1 << 30;
        if maxevents == 0 || maxevents > i32::MAX as usize / 12 {
            return -EINVAL;
        }
        let list = match self.fds.get(epfd) {
            Some(Some(FdEntry::Epoll(list))) => list,
            // A valid fd that is not an epoll instance: EINVAL.
            Some(Some(_)) => return -EINVAL,
            _ => return -EBADF,
        };
        let mut guard = list.lock();
        let mut ready_count = 0usize;
        for item in guard.iter_mut() {
            if ready_count >= maxevents {
                break;
            }
            let Some(slot) = self.watched_slot(item) else {
                continue;
            };
            let want = (item.events & 0xffff) as u16 | EPOLLERR_HUP as u16;
            // A closed target (POLLNVAL) is silently dropped like Linux's auto-removal.
            let mut revents = u32::from(self.poll_revents(slot, want) & !0x20);
            if item.events & EPOLLET != 0 {
                // Edge: a bit fires when it rises; bits that dropped re-arm.
                // Linux also queues an edge on every new write while already
                // readable (mio's eventfd waker never drains it): a grown
                // eventfd count / pipe or socket backlog re-arms IN.
                let level = self.fd_level(slot);
                if level > item.level {
                    item.reported &= !1;
                }
                item.level = level;
                item.reported &= revents;
                let fresh = revents & !item.reported;
                item.reported |= revents;
                revents = fresh;
            }
            if revents == 0 {
                continue;
            }
            if item.events & EPOLLONESHOT != 0 {
                item.events &= EPOLLET | EPOLLONESHOT;
            }
            let mut ev = [0u8; 12];
            ev[0..4].copy_from_slice(&revents.to_le_bytes());
            ev[4..12].copy_from_slice(&item.data.to_le_bytes());
            if let Err(e) = emit(ready_count, &ev) {
                return e;
            }
            ready_count += 1;
        }
        ready_count as i64
    }

    fn sys_statfs(&self, buf_ptr: u64) -> i64 {
        // Linux x86_64 `struct statfs` is 120 bytes: f_type(8) + f_bsize(8) + f_blocks(8) + f_bfree(8) + f_bavail(8)
        let mut st = [0u8; 120];
        st[0..8].copy_from_slice(&0x0102_1994u64.to_le_bytes()); // TMPFS_MAGIC
        st[8..16].copy_from_slice(&4096u64.to_le_bytes());
        // The sandbox's CoW delta quota: blocks and inodes (f_files/f_ffree).
        let u = self.vfs.usage();
        let blocks = (u.max_bytes / 4096) as u64;
        let free = (u.max_bytes.saturating_sub(u.bytes) / 4096) as u64;
        st[16..24].copy_from_slice(&blocks.to_le_bytes());
        st[24..32].copy_from_slice(&free.to_le_bytes());
        st[32..40].copy_from_slice(&free.to_le_bytes());
        st[40..48].copy_from_slice(&(u.max_inodes as u64).to_le_bytes());
        let ffree = u.max_inodes.saturating_sub(u.inodes) as u64;
        st[48..56].copy_from_slice(&ffree.to_le_bytes());
        st[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
        self.copy_out(buf_ptr, &st)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `Ok(0)` if `fd` names an open descriptor, else `Err(-EBADF)`.
    /// Set `FD_CLOEXEC` for `fd`; an out-of-table fd is a no-op (callers
    /// only pass fds they just validated or allocated), never a panic.
    fn set_cloexec(&mut self, fd: usize, on: bool) {
        if let Some(c) = self.fd_cloexec.get_mut(fd) {
            *c = on;
        }
    }

    /// The open entry for `fd`, or `None` for a closed or out-of-range fd.
    fn fd_entry(&self, fd: usize) -> Option<&FdEntry> {
        self.fds.get(fd).and_then(Option::as_ref)
    }

    fn fd_or_ebadf(&self, fd: u64) -> Result<i64, i64> {
        match self.fds.get(fd as usize) {
            Some(Some(_)) => Ok(0),
            _ => Err(-EBADF),
        }
    }

    fn sys_access(&self, path_ptr: u64) -> i64 {
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if self.vfs.is_dir(&self.cwd, &path)
            || self.file_data(&self.cwd, &path).is_ok()
            || self.vfs.socket_id(&self.cwd, &path).is_ok()
        {
            0
        } else {
            -2 // -ENOENT
        }
    }

    /// What this tenant's host-wide proc files show: its own memory charge,
    /// CPU time, processes and clock, plus fixed host facts
    /// (`procview`, fuzz `procfs_view_ignores_other_tenants`).
    fn tenant_view(&self) -> crate::procview::TenantView {
        crate::procview::TenantView {
            mem: memcg_stats(),
            host_frames: hal::mm::frame_stats().1,
            cpus: hal::percpu::online() as u64,
            cpu_us: cpu_stat_us(),
            procs: tasks::cgroup_members(self).0,
            uptime_ns: mono_ns().wrapping_sub(self.mono_lag),
        }
    }

    /// `/proc/stat`, `/proc/loadavg`, `/proc/uptime`, `/proc/meminfo`.
    fn host_proc_file(&self, norm: &str) -> Option<String> {
        Some(match norm {
            "/proc/stat" => self.tenant_view().stat(),
            "/proc/loadavg" => self.tenant_view().loadavg(),
            "/proc/uptime" => self.tenant_view().uptime(),
            "/proc/meminfo" => self.tenant_view().meminfo(),
            _ => return None,
        })
    }

    /// `sysinfo(2)`: the same tenant memory view as `/proc/meminfo`.
    fn sys_sysinfo(&self, ptr: u64) -> i64 {
        let (total, free) = tenant_mem();
        let mut b = [0u8; 112];
        let up = mono_ns().wrapping_sub(self.mono_lag) / 1_000_000_000;
        b[0..8].copy_from_slice(&up.to_le_bytes());
        b[32..40].copy_from_slice(&total.to_le_bytes()); // totalram
        b[40..48].copy_from_slice(&free.to_le_bytes()); // freeram
        let procs = tasks::cgroup_members(self).0.len().max(1) as u16;
        b[80..82].copy_from_slice(&procs.to_le_bytes());
        b[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
        self.copy_out(ptr, &b).map(|()| 0).unwrap_or_else(|e| e)
    }

    fn sys_zero_struct(&self, ptr: u64, len: usize) -> i64 {
        let buf = alloc::vec![0u8; len];
        self.copy_out(ptr, &buf).map(|()| 0).unwrap_or_else(|e| e)
    }

    fn sys_readv(&mut self, fd: u64, iov_ptr: u64, iovcnt: u64) -> i64 {
        if matches!(self.fd_entry(fd as usize), Some(FdEntry::Path(_))) {
            return -EBADF;
        }
        let count = match argcheck::iovcnt(iovcnt) {
            Ok(n) => n,
            Err(e) => return e,
        };
        // Linux imports the whole iovec array before reading anything, so a
        // bad array is EFAULT with no data consumed.
        let mut iovs = alloc::vec![0u8; count * 16];
        if let Err(e) = self.copy_in(iov_ptr, &mut iovs) {
            return e;
        }
        let mut total = 0i64;
        for iov in iovs.chunks_exact(16) {
            let base = decode::u64_at(&iov, 0);
            let len = decode::u64_at(&iov, 8);
            if len == 0 {
                continue;
            }
            let n = self.sys_read(fd, base, len);
            if n < 0 {
                return if total > 0 { total } else { n };
            }
            total += n;
            if (n as u64) < len {
                break;
            }
        }
        total
    }

    fn sys_truncate(&mut self, path_ptr: u64, new_len: usize) -> i64 {
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if (new_len as i64) < 0 {
            return -EINVAL;
        }
        // Only the truncated file's own object (K-a: not every mapping).
        let live = shm_file::lookup_path(&self.vfs, &self.cwd, &path);
        for o in &live {
            if !self.shm_prepare_truncate(o, new_len) {
                return -ENOMEM;
            }
        }
        for o in &live {
            shm_file::writeback_dirty(self, &o);
        }
        let r = self
            .vfs
            .truncate_file(&self.cwd, &path, new_len)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno());
        for o in live {
            self.shm_after_truncate(&o);
        }
        r
    }

    fn sys_fchdir(&mut self, fd: usize) -> i64 {
        let Some(Some(FdEntry::File { path, .. })) = self.fds.get(fd).cloned() else {
            return -EBADF;
        };
        if !self.vfs.is_dir("/", &path) {
            return -20; // -ENOTDIR
        }
        self.cwd = path;
        0
    }

    fn sys_getrlimit(&self, resource: u64, rlim_ptr: u64) -> i64 {
        let Some(&(cur, max)) = self.rlimits.get(resource as usize) else {
            return -EINVAL;
        };
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&cur.to_le_bytes());
        buf[8..16].copy_from_slice(&max.to_le_bytes());
        self.copy_out(rlim_ptr, &buf)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// Linux `prlimit64` (and `setrlimit` with `pid = 0, old = NULL`). The
    /// sandbox runs as root in its user namespace, so raising `rlim_max` is
    /// allowed; `cur > max` is `EINVAL`, other pids are `ESRCH`.
    fn sys_prlimit64(&mut self, pid: u64, resource: u64, new_ptr: u64, old_ptr: u64) -> i64 {
        let arg = i64::try_from(pid).unwrap_or(-1);
        let Some(t) = crate::ownership::own_target(arg, self.pid, self.vpid) else {
            return -3; // ESRCH
        };
        self.prlimit_own(t, resource, new_ptr, old_ptr)
    }

    /// `prlimit64` on the caller itself; the token proves the pid was ours.
    fn prlimit_own(
        &mut self,
        _t: crate::ownership::OwnTarget,
        resource: u64,
        new_ptr: u64,
        old_ptr: u64,
    ) -> i64 {
        let r = resource as usize;
        if r >= RLIM_NLIMITS {
            return -EINVAL;
        }
        let mut new = None;
        if new_ptr != 0 {
            let mut buf = [0u8; 16];
            if let Err(e) = self.copy_in(new_ptr, &mut buf) {
                return e;
            }
            let cur = u64::from_le_bytes(buf[0..8].try_into().unwrap_or_default());
            let max = u64::from_le_bytes(buf[8..16].try_into().unwrap_or_default());
            if cur > max {
                return -EINVAL;
            }
            if r == RLIMIT_NOFILE && max > MAX_FDS as u64 {
                return -1; // EPERM: above fs.nr_open
            }
            new = Some((cur, max));
        }
        if old_ptr != 0 {
            let r = self.sys_getrlimit(resource, old_ptr);
            if r < 0 {
                return r;
            }
        }
        if let Some(v) = new {
            self.rlimits[r] = v;
        }
        0
    }

    fn sys_clock_getres(&self, clk: u64, res_ptr: u64) -> i64 {
        let Some(res) = crate::clock::resolution_ns(clk) else {
            return -EINVAL;
        };
        if res_ptr == 0 {
            return 0;
        }
        self.copy_out(res_ptr, &crate::clock::timespec(res))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    fn sys_close_range(&mut self, first: usize, last: usize) -> i64 {
        if first > last {
            return -EINVAL;
        }
        let end = last.min(self.fds.len().saturating_sub(1));
        for fd in first..=end {
            let _ = self.close_fd(fd);
        }
        0
    }

    fn sys_fcntl(&mut self, fd: usize, cmd: u64, arg: u64) -> i64 {
        const F_DUPFD: u64 = 0;
        const F_DUPFD_CLOEXEC: u64 = 1030;
        if self.fd_entry(fd).is_none() {
            return -EBADF;
        }
        if let Some(FdEntry::Path(desc)) = self.fd_entry(fd) {
            match cmd {
                3 => return desc.flags as i64,
                F_DUPFD | F_DUPFD_CLOEXEC | 1 | 2 => (),
                _ => return -EBADF,
            }
        }
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let min_fd = arg as usize;
                if min_fd >= self.fds.len() {
                    return -EINVAL;
                }
                let Some(entry) = self.fd_entry(fd).cloned() else {
                    return -EBADF;
                };
                match self.fds.alloc_from(min_fd, entry.clone()) {
                    Ok(i) => {
                        if let FdEntry::PipeWrite(pipe) = &entry {
                            pipe.lock().writers += 1;
                        }
                        self.set_cloexec(i, cmd == F_DUPFD_CLOEXEC);
                        i as i64
                    }
                    Err((_, true)) => -EMFILE,
                    Err((_, false)) => -ENFILE,
                }
            }
            1 => i64::from(self.fd_cloexec.get(fd).copied().unwrap_or(false)), // F_GETFD
            2 => {
                self.set_cloexec(fd, arg & 1 != 0);
                0
            } // F_SETFD
            4 => {
                // F_SETFL: O_NONBLOCK reaches pipes, eventfds and local sockets.
                let _ = self.set_pipe_nonblocking(fd, arg & 0o4000 != 0);
                if let Some(Some(FdEntry::File { offset, .. })) = self.fds.get(fd) {
                    offset.set_append(arg & O_APPEND_FLAG != 0);
                }
                0
            }
            3 => {
                // F_GETFL: access mode (+ O_NONBLOCK); stdio's fdopen checks it.
                let nb = 0o4000;
                let Some(cur) = self.fd_entry(fd) else {
                    return -EBADF;
                };
                match cur {
                    FdEntry::File {
                        writable, offset, ..
                    } => {
                        let app = if offset.append() {
                            O_APPEND_FLAG as i64
                        } else {
                            0
                        };
                        let acc = match offset.0.acc.load(core::sync::atomic::Ordering::Relaxed) {
                            0 => {
                                if *writable {
                                    2
                                } else {
                                    0
                                }
                            }
                            a => i64::from(a - 1),
                        };
                        app | acc
                    }
                    FdEntry::PipeRead(p) => {
                        if p.lock().read_nonblocking {
                            nb
                        } else {
                            0
                        }
                    }
                    FdEntry::PipeWrite(p) => 1 | if p.lock().write_nonblocking { nb } else { 0 },
                    FdEntry::ConsoleOut => 1,
                    FdEntry::EventFd(e) => 2 | if e.lock().nonblocking { nb } else { 0 },
                    FdEntry::SignalFd(e) => 2 | if e.lock().nonblocking { nb } else { 0 },
                    FdEntry::Local(s) => {
                        let on = s.nonblocking.load(core::sync::atomic::Ordering::Relaxed);
                        2 | if on { nb } else { 0 }
                    }
                    FdEntry::Socket(f) => 2 | if inet_sys::blocks(f) { 0 } else { nb },
                    _ => 2,
                }
            }
            // F_GETPIPE_SZ: the fixed pipe capacity; EBADF-like EINVAL otherwise.
            1032 => match self.fd_entry(fd) {
                Some(FdEntry::PipeRead(_) | FdEntry::PipeWrite(_)) => PIPE_CAP as i64,
                Some(_) => -EINVAL,
                None => -EBADF,
            },
            // F_DUPFD_QUERY: 1 if `arg` names the same open file description.
            1027 => {
                let (Some(other), Some(cur)) =
                    (self.fd_entry(arg as i32 as usize), self.fd_entry(fd))
                else {
                    return -EBADF;
                };
                i64::from(same_description(cur, other))
            }
            // F_GETLK / F_SETLK / F_SETLKW: POSIX record locks.
            5..=7 => self.fcntl_lock(fd, cmd, arg),
            // F_SETSIG: 0 (default SIGIO) or a valid signal number.
            10 => {
                if arg > 64 {
                    -EINVAL
                } else {
                    0
                }
            }
            // F_SETOWN_EX: struct f_owner_ex { int type; pid_t pid; },
            // type F_OWNER_TID(0)/PID(1)/PGRP(2).
            15 => {
                let mut b = [0u8; 8];
                if let Err(e) = self.copy_in(arg, &mut b) {
                    return e;
                }
                if decode::u32_at(&b, 0) > 2 {
                    return -EINVAL;
                }
                0
            }
            // F_GETOWN_EX: no owner set: { F_OWNER_PID, 0 }.
            16 => match self.copy_out(arg, &[1, 0, 0, 0, 0, 0, 0, 0]) {
                Ok(()) => 0,
                Err(e) => e,
            },
            // F_GETOWNER_UIDS: { uid, euid } of the owner (none: 0, 0).
            17 => match self.copy_out(arg, &[0u8; 8]) {
                Ok(()) => 0,
                Err(e) => e,
            },
            // F_SETLEASE: regular files only; F_RDLCK needs a read-only
            // open (EAGAIN otherwise), F_WRLCK/F_UNLCK are accepted.
            1024 => {
                let Some(FdEntry::File { writable, .. }) = self.fd_entry(fd) else {
                    return -EINVAL;
                };
                match arg {
                    0 if *writable => -EAGAIN,
                    0..=2 => 0,
                    _ => -EINVAL,
                }
            }
            // F_GETLEASE: no lease held.
            1025 => 2,
            // Accepted no-ops: owner/signal (8, 9, 11),
            // OFD locks (36-38), notify (1026), pipe resize (1031),
            // seals (1033, 1034), rw hints (1035-1038).
            8 | 9 | 11 | 36..=38 | 1026 | 1031 | 1033..=1038 => 0,
            _ => -EINVAL,
        }
    }

    /// `fcntl(F_GETLK/F_SETLK/F_SETLKW)` on `struct flock` (Linux
    /// `fcntl_getlk`/`fcntl_setlk`): EBADF for a lock type the open mode does
    /// not allow, EINVAL for a bad type/whence or a range before offset 0,
    /// EAGAIN on conflict (F_SETLKW blocks in `blocking_epilogue`).
    fn fcntl_lock(&mut self, fd: usize, cmd: u64, arg: u64) -> i64 {
        use crate::reclock::{F_RDLCK, F_UNLCK, F_WRLCK, LOCKS};
        let Some(FdEntry::File {
            path,
            offset,
            writable,
        }) = self.fd_entry(fd).cloned()
        else {
            // Pipes, sockets, devices: no shared file to lock against, but
            // the `struct flock` is still read and validated (EFAULT/EINVAL),
            // and F_GETLK reports F_UNLCK like Linux on an unlocked file.
            let mut b = [0u8; 32];
            if let Err(e) = self.copy_in(arg, &mut b) {
                return e;
            }
            let typ = i16::from_le_bytes([b[0], b[1]]);
            if !matches!(typ, F_RDLCK | F_WRLCK | F_UNLCK) {
                return -EINVAL;
            }
            if cmd == 5 {
                if let Err(e) = self.copy_out(arg, &F_UNLCK.to_le_bytes()) {
                    return e;
                }
            }
            return 0;
        };
        let mut b = [0u8; 32];
        if let Err(e) = self.copy_in(arg, &mut b) {
            return e;
        }
        let typ = i16::from_le_bytes([b[0], b[1]]);
        let whence = i16::from_le_bytes([b[2], b[3]]);
        let l_start = decode::i64_at(&b, 8);
        let l_len = decode::i64_at(&b, 16);
        if !matches!(typ, F_RDLCK | F_WRLCK | F_UNLCK) {
            return -EINVAL;
        }
        let base = match whence {
            0 => 0,
            1 => offset.get() as i64,
            2 => self.file_data("/", &path).map(|d| d.len()).unwrap_or(0) as i64,
            _ => return -EINVAL,
        };
        let Some(mut start) = base.checked_add(l_start) else {
            return -EOVERFLOW;
        };
        let mut end = if l_len > 0 {
            match start.checked_add(l_len) {
                Some(e) => e as u64,
                None => return -EOVERFLOW,
            }
        } else if l_len < 0 {
            let e = start;
            start += l_len;
            e as u64
        } else {
            u64::MAX
        };
        if start < 0 {
            return -EINVAL;
        }
        let start = start as u64;
        if end == start {
            end = u64::MAX; // only reachable for l_len == 0 at offset 0
        }
        let ns = self.vfs.ns_id();
        let mut t = LOCKS.lock();
        if cmd == 5 {
            // F_GETLK: report the first conflicting lock, or F_UNLCK.
            if typ == F_UNLCK {
                return -EINVAL;
            }
            match t.conflict(ns, &path, self.pid, typ == F_WRLCK, start, end) {
                Some(l) => {
                    let len = if l.end == u64::MAX {
                        0
                    } else {
                        (l.end - l.start) as i64
                    };
                    b[..2]
                        .copy_from_slice(&(if l.write { F_WRLCK } else { F_RDLCK }).to_le_bytes());
                    b[2..4].copy_from_slice(&0i16.to_le_bytes());
                    b[8..16].copy_from_slice(&(l.start as i64).to_le_bytes());
                    b[16..24].copy_from_slice(&len.to_le_bytes());
                    b[24..28].copy_from_slice(&(l.pid as i32).to_le_bytes());
                }
                None => b[..2].copy_from_slice(&F_UNLCK.to_le_bytes()),
            }
            drop(t);
            return match self.copy_out(arg, &b) {
                Ok(()) => 0,
                Err(e) => e,
            };
        }
        let acc = offset.0.acc.load(core::sync::atomic::Ordering::Relaxed);
        let (can_r, can_w) = match acc {
            0 => (true, writable),
            1 => (true, false),
            2 => (false, true),
            _ => (true, true),
        };
        if (typ == F_RDLCK && !can_r) || (typ == F_WRLCK && !can_w) {
            return -EBADF;
        }
        if typ != F_UNLCK
            && t.conflict(ns, &path, self.pid, typ == F_WRLCK, start, end)
                .is_some()
        {
            return -EAGAIN;
        }
        t.set(ns, &path, self.pid, typ, start, end);
        0
    }

    fn sys_statx(&self, dirfd: i64, path_ptr: u64, flags: u64, statx_ptr: u64) -> i64 {
        // Linux statx: AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH |
        // AT_STATX_SYNC_TYPE, and SYNC_TYPE may not be both FORCE and DONT.
        if flags as u32 & !0x7900 != 0 || flags as u32 & 0x6000 == 0x6000 {
            return -EINVAL;
        }
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        // Linux: an empty path names `dirfd` only with AT_EMPTY_PATH.
        if path.is_empty() && flags & 0x1000 == 0 {
            return -ENOENT;
        }
        if flags & AT_SYMLINK_NOFOLLOW != 0 && !path.is_empty() && self.vfs.has_links() {
            if let Ok(p) = self.at_path(dirfd, path.clone()) {
                if let Some(len) = self.lstat_link(&p) {
                    let stx = statx_buf(0o120777, 1, self.vfs.ino(&p), len as u64, 1);
                    return self
                        .copy_out(statx_ptr, &stx)
                        .map(|()| 0)
                        .unwrap_or_else(|e| e);
                }
            }
        }
        let (is_dir, len, norm) = if dirfd >= 0 && path.is_empty() {
            let Some(Some(entry)) = self.fds.get(dirfd as usize) else {
                return -EBADF;
            };
            if let FdEntry::Path(d) = entry {
                if flags & 0x1000 == 0 {
                    return -2;
                }
                let mut stat = [0u8; 144];
                self.path_fd_stat(d, &mut stat);
                let w = |o: usize| u64::from_le_bytes(stat[o..o + 8].try_into().unwrap_or([0; 8]));
                // struct stat: st_ino @8, st_nlink @16, st_mode @24 (u32), st_size @48.
                let stx = statx_buf(w(24) as u16, w(16) as u32, w(8), w(48), 1);
                return self
                    .copy_out(statx_ptr, &stx)
                    .map(|()| 0)
                    .unwrap_or_else(|e| e);
            }
            let FdEntry::File { path: p, .. } = entry else {
                // statx(fd, "", AT_EMPTY_PATH) on a pipe/console/socket is
                // fstat: ripgrep stats stdout this way (EBADF made it close fd 1).
                let mode: u16 = if matches!(entry, FdEntry::ConsoleOut) {
                    0o020666 // S_IFCHR
                } else {
                    0o010600 // S_IFIFO
                };
                let stx = statx_buf(mode, 1, 0x1_0000_0000u64 + dirfd as u64, 0, 0);
                return self
                    .copy_out(statx_ptr, &stx)
                    .map(|()| 0)
                    .unwrap_or_else(|e| e);
            };
            let d = self.vfs.is_dir("/", p);
            let l = if d {
                4096u64
            } else {
                self.vfs
                    .read_file("/", p)
                    .map(|b| b.len() as u64)
                    .unwrap_or(0)
            };
            (d, l, p.clone())
        } else {
            let path = match self.at_path(dirfd, path) {
                Ok(p) => p,
                Err(e) => return e,
            };
            if let Some(v) = self.stat_fast(&path) {
                let nlink: u32 = if v.is_dir { 2 } else { v.nlink as u32 };
                let stx = statx_buf(v.mode as u16, nlink, v.ino, v.len, 1);
                return self
                    .copy_out(statx_ptr, &stx)
                    .map(|()| 0)
                    .unwrap_or_else(|e| e);
            }
            let d = self.vfs.is_dir(&self.cwd, &path);
            let l = if d || matches!(self.vfs.socket_id(&self.cwd, &path), Ok(Some(_))) {
                if d { 4096u64 } else { 0 }
            } else {
                match self.file_data(&self.cwd, &path) {
                    Ok(b) => b.len() as u64,
                    Err(e) => return e.to_errno(),
                }
            };
            (d, l, path)
        };
        let stx = self.statx_vfs(&norm, is_dir, len);
        self.copy_out(statx_ptr, &stx)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// The `struct statx` `sys_statx` writes for a VFS node (the general path).
    fn statx_vfs(&self, norm: &str, is_dir: bool, len: u64) -> [u8; 256] {
        let mode = node_mode(&self.vfs, "/", norm) as u16;
        // stx_nlink, as `fstat` reports it (dirs 2, files their link count).
        let nlink: u32 = if is_dir { 2 } else { self.vfs.nlink(norm) as u32 };
        // stx_dev_minor 1 matches st_dev 1.
        statx_buf(mode, nlink, self.vfs.ino(norm), len, 1)
    }

    /// Target length if `path` (from cwd) names a symlink, unfollowed.
    fn lstat_link(&self, path: &str) -> Option<usize> {
        if !self.vfs.has_links() {
            return None;
        }
        self.vfs.readlink(&self.cwd, path).ok().map(|t| t.len())
    }

    /// symlink(2)/symlinkat(2): a real `S_IFLNK` inode (target stored
    /// verbatim, resolved at walk time inside the tenant root).
    fn sys_symlinkat(&mut self, target_ptr: u64, dirfd: i64, path_ptr: u64) -> i64 {
        let target = match self.read_user_cstr(target_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let raw = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        if raw.is_empty() || target.is_empty() {
            return -2;
        }
        if let Some(pin) = self.at_pin(dirfd, &raw) {
            let op = crate::vfs::DirectoryMutation::Symlink(target.as_bytes());
            return self
                .vfs
                .mutate_at_directory(pin, &raw, op)
                .map_or_else(|e| e.to_errno(), |()| 0);
        }
        let raw = match self.at_path(dirfd, raw) {
            Ok(p) => p,
            Err(e) => return e,
        };

        let cwd = self.cwd.clone();
        self.vfs
            .symlink(target.as_bytes(), &cwd, &raw)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    /// `link`/`linkat`: a real hard link (one inode, two names; st_nlink 2).
    fn sys_link(&mut self, old_ptr: u64, new_ptr: u64, follow: bool) -> i64 {
        let old_p = match self.read_user_cstr(old_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let new_p = match self.read_user_cstr(new_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };

        self.vfs
            .link(&self.cwd, &old_p, &new_p, follow)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    /// `linkat`: dirfd-relative names, `AT_SYMLINK_FOLLOW`, and naming an
    /// open file by fd (`AT_EMPTY_PATH` with `""`, or the followed magic
    /// link `/proc/self/fd/N`), which is how an `O_TMPFILE` gets a name.
    fn sys_linkat(
        &mut self,
        olddirfd: i64,
        old_ptr: u64,
        newdirfd: i64,
        new_ptr: u64,
        flags: u64,
    ) -> i64 {
        const AT_SYMLINK_FOLLOW: u64 = 0x400;
        const AT_EMPTY_PATH: u64 = 0x1000;
        if flags & !(AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) != 0 {
            return -EINVAL;
        }
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let (old_raw, new_raw) = match (self.read_user_cstr(old_ptr), self.read_user_cstr(new_ptr))
        {
            (Ok(o), Ok(n)) => (o, n),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        let new_p = match self.at_path(newdirfd, new_raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        // The open file named by fd, if the old name is one.
        let by_fd = if old_raw.is_empty() {
            if flags & AT_EMPTY_PATH == 0 || olddirfd as i32 == -100 {
                return -2; // ENOENT
            }
            Some(olddirfd)
        } else if follow {
            let pid = alloc::format!("/proc/{}/fd/", self.vpid);
            old_raw
                .strip_prefix("/proc/self/fd/")
                .or_else(|| old_raw.strip_prefix(pid.as_str()))
                .and_then(|n| n.parse::<i64>().ok())
        } else {
            None
        };

        if let Some(fd) = by_fd {
            let path = match self.fds.get(fd as usize) {
                Some(Some(FdEntry::File { path, .. })) => path.clone(),
                // Pipes, sockets, ...: another filesystem.
                Some(Some(_)) => return -18, // EXDEV
                _ => return -EBADF,
            };
            let r = if path.starts_with(crate::vfs::HANDLE_PREFIX) {
                self.vfs.link_handle(&path, &self.cwd, &new_p)
            } else {
                self.vfs.link(&self.cwd, &path, &new_p, true)
            };
            return r.map(|()| 0).unwrap_or_else(|e| e.to_errno());
        }
        let old_p = match self.at_path(olddirfd, old_raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        self.vfs
            .link(&self.cwd, &old_p, &new_p, follow)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn sys_newfstatat(&self, dirfd: i64, path_ptr: u64, stat_ptr: u64, flags: u64) -> i64 {
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        // vfs_statx: AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH |
        // AT_STATX_SYNC_TYPE only (checked after the name is copied in).
        if flags & !(0x100 | 0x800 | 0x1000 | 0x6000) != 0 {
            return -EINVAL;
        }
        // glibc implements fstat(fd, &st) via newfstatat(fd, "", &st, AT_EMPTY_PATH).
        if dirfd >= 0 && path.is_empty() {
            if flags & 0x1000 == 0 {
                return -2;
            }
            return self.sys_fstat(dirfd as usize, stat_ptr);
        }
        if let Some(pin) = self.at_pin(dirfd, &path) {
            let opened =
                match self
                    .vfs
                    .open_at_directory(pin, &path, flags & AT_SYMLINK_NOFOLLOW == 0)
                {
                    Ok(o) => o,
                    Err(e) => return e.to_errno(),
                };
            let desc = match Self::path_description(opened, O_PATH) {
                Ok(d) => d,
                Err(e) => return e,
            };
            let mut st = [0; 144];
            self.path_fd_stat(&desc, &mut st);
            return self.copy_out(stat_ptr, &st).map_or_else(|e| e, |()| 0);
        }
        let path = match self.at_path(dirfd, path) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let mut st = [0u8; 144];
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            if let Some(len) = self.lstat_link(&path) {
                st[0..8].copy_from_slice(&1u64.to_le_bytes());
                st[8..16].copy_from_slice(&self.vfs.ino(&path).to_le_bytes());
                st[16..24].copy_from_slice(&1u64.to_le_bytes());
                st[24..28].copy_from_slice(&0o120777u32.to_le_bytes());
                st[48..56].copy_from_slice(&(len as i64).to_le_bytes());
                st[56..64].copy_from_slice(&4096i64.to_le_bytes());
                return self
                    .copy_out(stat_ptr, &st)
                    .map(|()| 0)
                    .unwrap_or_else(|e| e);
            }
        }
        if let Some(v) = self.stat_fast(&path) {
            st[0..8].copy_from_slice(&1u64.to_le_bytes());
            st[8..16].copy_from_slice(&v.ino.to_le_bytes());
            st[16..24].copy_from_slice(&v.nlink.to_le_bytes());
            st[24..28].copy_from_slice(&v.mode.to_le_bytes());
            if !v.is_dir && !v.is_sock {
                st[48..56].copy_from_slice(&(v.len as i64).to_le_bytes());
            }
            st[56..64].copy_from_slice(&4096i64.to_le_bytes());
            return self
                .copy_out(stat_ptr, &st)
                .map(|()| 0)
                .unwrap_or_else(|e| e);
        }
        // Same (st_dev, st_ino) identity as fstat/statx: clang's FileManager
        // and cargo dedupe files and directories by it.
        if let Ok(norm) = crate::vfs::CowVfs::normalize_path(&self.cwd, &path) {
            st[0..8].copy_from_slice(&1u64.to_le_bytes());
            st[8..16].copy_from_slice(&self.vfs.ino(&norm).to_le_bytes());
            st[16..24].copy_from_slice(&self.vfs.nlink(&norm).to_le_bytes()); // st_nlink
            st[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
        }
        if self.vfs.is_dir(&self.cwd, &path)
            || matches!(self.vfs.socket_id(&self.cwd, &path), Ok(Some(_)))
        {
            let mode = node_mode(&self.vfs, &self.cwd, &path);
            st[24..28].copy_from_slice(&mode.to_le_bytes());
        } else {
            let data = match self.file_data(&self.cwd, &path) {
                Ok(d) => d,
                Err(e) => return e.to_errno(),
            };
            // Linux x86_64 `struct stat` is 144 bytes; st_mode @ offset 24, st_size @ offset 48.
            let mode: u32 = reg_mode(&self.vfs, &self.cwd, &path);
            st[24..28].copy_from_slice(&mode.to_le_bytes());
            st[48..56].copy_from_slice(&(data.len() as i64).to_le_bytes());
        }
        self.copy_out(stat_ptr, &st)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `capget(hdr, data)`: unknown version writes the preferred one back
    /// and fails EINVAL; a NULL `data` is a version probe.
    fn sys_capget(&mut self, hdr: u64, data: u64) -> i64 {
        let (n, t) = match self.cap_header(hdr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if data == 0 {
            return 0;
        }
        let b = crate::caps::encode(self.own_caps(t), n);
        self.copy_out(data, &b[..12 * n])
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `capset(hdr, data)`: only the caller itself (pid 0 or own pid).
    fn sys_capset(&mut self, hdr: u64, data: u64) -> i64 {
        let (n, t) = match self.cap_header(hdr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut b = [0u8; 24];
        if let Err(e) = self.copy_in(data, &mut b[..12 * n]) {
            return e;
        }
        let (e, p, i) = crate::caps::decode(&b, n);
        self.own_caps(t).capset(e, p, i).map(|()| 0).unwrap_or_else(|e| e)
    }

    /// The caller's capability sets; the token proves the header pid was ours.
    fn own_caps(&mut self, _t: crate::ownership::OwnTarget) -> &mut crate::caps::Caps {
        &mut self.caps
    }

    /// Validate a `__user_cap_header_struct`; returns the data word count.
    fn cap_header(&mut self, hdr: u64) -> Result<(usize, crate::ownership::OwnTarget), i64> {
        let mut h = [0u8; 8];
        self.copy_in(hdr, &mut h)?;
        let version = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let pid = i32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        let Some(n) = crate::caps::data_words(version) else {
            self.copy_out(hdr, &crate::caps::V3.to_le_bytes())?;
            return Err(-EINVAL);
        };
        if pid < 0 {
            return Err(-EINVAL);
        }
        let Some(t) = crate::ownership::own_target(pid as i64, self.pid, self.vpid) else {
            return Err(-1 /* EPERM */);
        };
        Ok((n, t))
    }

    /// `getpgid`/`getsid` answer for the caller; the token proves the pid
    /// argument named it.
    fn own_ids(&self, _t: crate::ownership::OwnTarget, pgid: bool) -> i64 {
        if pgid { self.task.pgid } else { self.vpid }
    }

    /// `prctl` capability and no_new_privs options; others succeed as no-ops.
    /// Capability-related `prctl` options (`None`: not a cap option).
    fn sys_prctl_caps(&mut self, op: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> Option<i64> {
        const PR_GET_KEEPCAPS: u64 = 7;
        const PR_SET_KEEPCAPS: u64 = 8;
        const PR_CAPBSET_READ: u64 = 23;
        const PR_CAPBSET_DROP: u64 = 24;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_GET_NO_NEW_PRIVS: u64 = 39;
        const PR_CAP_AMBIENT: u64 = 47;
        let r = match op {
            PR_GET_KEEPCAPS => Ok(self.caps.keep as i64),
            PR_SET_KEEPCAPS if a2 > 1 => Err(-EINVAL),
            PR_SET_KEEPCAPS => {
                self.caps.keep = a2 == 1;
                Ok(0)
            }
            PR_CAPBSET_READ => self.caps.bset_read(a2),
            PR_CAPBSET_DROP => self.caps.bset_drop(a2),
            PR_SET_NO_NEW_PRIVS if a2 != 1 || a3 | a4 | a5 != 0 => Err(-EINVAL),
            PR_SET_NO_NEW_PRIVS => {
                self.caps.no_new_privs = true;
                Ok(0)
            }
            PR_GET_NO_NEW_PRIVS if a2 | a3 | a4 | a5 != 0 => Err(-EINVAL),
            PR_GET_NO_NEW_PRIVS => Ok(self.caps.no_new_privs as i64),
            PR_CAP_AMBIENT => self.caps.ambient(a2, a3, a4, a5),
            _ => return None,
        };
        Some(r.unwrap_or_else(|e| e))
    }

    fn sys_unshare(&mut self, flags: u64) -> i64 {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        if (flags & !(CLONE_NEWNS | CLONE_NEWUSER)) != 0 {
            return -EINVAL;
        }
        const CAP_SYS_ADMIN: u64 = 21;
        if flags & CLONE_NEWUSER == 0 && self.caps.eff & (1 << CAP_SYS_ADMIN) == 0 {
            return -1 /* EPERM */;
        }
        if (flags & CLONE_NEWUSER) != 0 {
            self.vfs.unshare_user();
            self.caps.enter_new_userns();
        }
        if (flags & CLONE_NEWNS) != 0 {
            // New mount namespace: same files, private copy of the mount
            // table (Linux: MS_SHARED copies become slaves). Mounts copied
            // into a new user namespace are locked (MNT_LOCKED).

            self.vfs = self.vfs.unshare_mounts((flags & CLONE_NEWUSER) != 0);
        }
        0
    }

    /// fstat of an open VFS file, fast path (K-a): one resolve + one lock
    /// via `stat_fast` (the view newfstatat uses) instead of 5 resolves plus
    /// a `file_data` that writes back every shared mapping and may
    /// materialize a lazy file just to learn its length. False: not an
    /// ordinary inode, use [`Self::fstat_file_slow`]. Byte-identical to the
    /// slow path (`fstat_fast_matches_slow`).
    fn fstat_file_fast(&self, path: &str, st: &mut [u8; 144]) -> bool {
        let Some(v) = path
            .starts_with('/')
            .then(|| self.stat_fast(path))
            .flatten()
        else {
            return false;
        };
        st[0..8].copy_from_slice(&1u64.to_le_bytes());
        st[8..16].copy_from_slice(&v.ino.to_le_bytes());
        st[16..24].copy_from_slice(&v.nlink.to_le_bytes());
        st[24..28].copy_from_slice(&v.mode.to_le_bytes());
        let len = if v.is_sock { 0 } else { v.len as i64 };
        st[48..56].copy_from_slice(&len.to_le_bytes());
        st[56..64].copy_from_slice(&4096i64.to_le_bytes());
        true
    }

    fn fstat_file_slow(&self, path: &str, st: &mut [u8; 144]) {
        let pmode = self.proc_self_mode(path);
        let is_dir = self.vfs.is_dir("/", path) || pmode == Some(0o040500);
        let len = if is_dir {
            4096i64
        } else {
            self.file_data("/", path).map(|d| d.len()).unwrap_or(0) as i64
        };
        let ino = self.vfs.ino(path);
        let mode = pmode.unwrap_or_else(|| node_mode(&self.vfs, "/", path));
        st[0..8].copy_from_slice(&1u64.to_le_bytes()); // st_dev
        st[8..16].copy_from_slice(&ino.to_le_bytes()); // st_ino
        st[16..24].copy_from_slice(&self.vfs.nlink(path).to_le_bytes()); // st_nlink
        st[56..64].copy_from_slice(&4096i64.to_le_bytes()); // st_blksize
        st[24..28].copy_from_slice(&mode.to_le_bytes());
        st[48..56].copy_from_slice(&len.to_le_bytes());
    }

    fn path_fd_stat(&self, desc: &PathDescriptor, st: &mut [u8; 144]) {
        match &desc.object {
            PathObject::File(key, _token) => self.fstat_file_slow(key, st),
            object => {
                let (ino, len) = match object {
                    PathObject::Directory(pin) => (pin.ino(), 4096),
                    PathObject::ProcDirectory { ino, .. } => (*ino, 0),
                    PathObject::Symlink(ino, target) => (*ino, target.len() as u64),
                    PathObject::File(..) => return,
                };
                st[0..8].copy_from_slice(&1u64.to_le_bytes());
                st[8..16].copy_from_slice(&ino.to_le_bytes());
                st[16..24].copy_from_slice(&1u64.to_le_bytes());
                st[24..28].copy_from_slice(&desc.mode.to_le_bytes());
                st[48..56].copy_from_slice(&len.to_le_bytes());
                st[56..64].copy_from_slice(&4096u64.to_le_bytes());
            }
        }
    }

    fn sys_fstat(&self, fd: usize, stat_ptr: u64) -> i64 {
        let Some(Some(entry)) = self.fds.get(fd) else {
            return -EBADF;
        };
        let mut st = [0u8; 144];
        match entry {
            FdEntry::ConsoleOut => {
                let mode: u32 = 0o020666; // S_IFCHR
                st[24..28].copy_from_slice(&mode.to_le_bytes());
            }
            FdEntry::Path(desc) => {
                self.path_fd_stat(desc, &mut st);
            }
            FdEntry::File { path, .. } => {
                if !self.fstat_file_fast(path, &mut st) {
                    self.fstat_file_slow(path, &mut st);
                }
            }
            FdEntry::Socket(_) | FdEntry::Local(_) => {
                let mode: u32 = 0o140777; // S_IFSOCK
                st[24..28].copy_from_slice(&mode.to_le_bytes());
            }
            _ => {
                let mode: u32 = 0o010600; // S_IFIFO
                st[24..28].copy_from_slice(&mode.to_le_bytes());
            }
        }
        self.copy_out(stat_ptr, &st)
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    fn sys_sched_getaffinity(&self, mask_ptr: u64) -> i64 {
        let mask: u64 = 1;
        self.copy_out(mask_ptr, &mask.to_le_bytes())
            .map(|()| 8)
            .unwrap_or_else(|e| e)
    }

    fn sys_execve(&mut self, path_ptr: u64) -> i64 {
        let _cost = hal::cost::scope(hal::cost::OP_EXEC);
        let path = match self.read_user_cstr(path_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        self.writeback_shared_files(0, u64::MAX);
        let elf_bytes = match self.file_data(&self.cwd, &path) {
            Ok(b) => b,
            Err(e) => return e.to_errno(),
        };
        // If the binary specifies a dynamic linker (`PT_INTERP`, e.g. `/lib/ld-musl-x86_64.so.1`),
        // resolve and load the interpreter from the CoW VFS.
        let image_to_load = if let Some(interp_path) = crate::elf::parse_interp(&elf_bytes) {
            match self.file_data("/", &interp_path) {
                Ok(b) => b,
                Err(e) => return e.to_errno(),
            }
        } else {
            elf_bytes
        };
        let loaded = match crate::elf::load_elf64(&image_to_load) {
            Ok(l) => l,
            Err(_) => return -8, // -ENOEXEC
        };
        crate::elf::unload_elf(loaded);
        self.last_child_status = Some((self.pid + 1, 0));
        0
    }

    /// `rt_sigaction(sig, act, oact, sigsetsize)`.
    fn sys_rt_sigaction(&mut self, sig: u64, act_ptr: u64, oact_ptr: u64, setsize: u64) -> i64 {
        use crate::signal::{SigAction, UNBLOCKABLE};
        if setsize != 8 || !(1..=64).contains(&sig) {
            return -EINVAL;
        }
        if act_ptr != 0 && (sig == SIGKILL || sig == SIGSTOP) {
            return -EINVAL;
        }
        let old = self.sigact.get(sig);
        if act_ptr != 0 {
            let mut raw = [0u8; 32];
            if let Err(e) = self.copy_in(act_ptr, &mut raw) {
                return e;
            }
            let mut act = SigAction::from_bytes(&raw);
            act.mask &= !UNBLOCKABLE;
            self.sigact.set(sig, act);
            // POSIX: setting SIG_IGN (or SIG_DFL of a default-ignored signal)
            // discards a pending instance.
            if act.handler == crate::signal::SIG_IGN
                || (act.handler == 0 && crate::signal::default_ignored(sig))
            {
                let bit = crate::signal::sigbit(sig);
                self.sig_pending &= !bit;
                self.thread_pending &= !bit;
                for t in self.runnable.iter_mut() {
                    t.sig_pending &= !bit;
                }
                for e in self.futex_parked.iter_mut() {
                    e.2.sig_pending &= !bit;
                }
                for e in self.leased.iter_mut() {
                    tasks::lease::edit_pending(&mut e.1.sig_pending, bit, false);
                }
            }
        }
        if oact_ptr != 0 {
            if let Err(e) = self.copy_out(oact_ptr, &old.to_bytes()) {
                return e;
            }
        }
        0
    }

    /// `rt_sigprocmask(how, set, oset, sigsetsize)`. Delivery of newly
    /// unblocked signals happens in `handle_syscall` after this returns 0.
    fn sys_rt_sigprocmask(&mut self, how: u64, set: u64, oset: u64, setsize: u64) -> i64 {
        if setsize != 8 {
            return -EINVAL;
        }
        let old = self.sig_blocked;
        if set != 0 {
            let mut raw = [0u8; 8];
            if let Err(e) = self.copy_in(set, &mut raw) {
                return e;
            }
            let s = u64::from_le_bytes(raw);
            let new = match how {
                0 => old | s,
                1 => old & !s,
                2 => s,
                _ => return -EINVAL,
            };
            self.sig_blocked = new & !crate::signal::UNBLOCKABLE;
        }
        if oset != 0 {
            if let Err(e) = self.copy_out(oset, &old.to_le_bytes()) {
                return e;
            }
        }
        0
    }

    /// `sigaltstack(ss, old_ss)` (Linux `do_sigaltstack`): ss_flags 0 or
    /// SS_DISABLE, optionally | SS_AUTODISARM; a stack below MINSIGSTKSZ is
    /// ENOMEM; EPERM while running on the current alternate stack.
    fn sys_sigaltstack(&mut self, ss: u64, old: u64) -> i64 {
        const SS_ONSTACK: u32 = 1;
        const SS_DISABLE: u32 = 2;
        const SS_AUTODISARM: u32 = 1 << 31;
        const MINSIGSTKSZ: u64 = 2048;
        let (sp, size, flags) = self.altstack;
        let rsp = hal::syscall::current_user_regs().rsp;
        let on = size != 0 && rsp.wrapping_sub(sp) < size;
        if old != 0 {
            let f = if size == 0 {
                SS_DISABLE
            } else if on {
                SS_ONSTACK
            } else {
                flags & SS_AUTODISARM
            };
            let mut b = [0u8; 24];
            b[..8].copy_from_slice(&sp.to_le_bytes());
            b[8..12].copy_from_slice(&f.to_le_bytes());
            b[16..].copy_from_slice(&size.to_le_bytes());
            if let Err(e) = self.copy_out(old, &b) {
                return e;
            }
        }
        if ss != 0 {
            let mut b = [0u8; 24];
            if let Err(e) = self.copy_in(ss, &mut b) {
                return e;
            }
            if on {
                return -1; // EPERM
            }
            let nsp = decode::u64_at(&b, 0);
            let nf = decode::u32_at(&b, 8);
            let nsize = decode::u64_at(&b, 16);
            let mode = nf & !SS_AUTODISARM;
            if mode != 0 && mode != SS_DISABLE && mode != SS_ONSTACK {
                return -EINVAL;
            }
            if mode == SS_DISABLE {
                self.altstack = (0, 0, 0);
            } else {
                if nsize < MINSIGSTKSZ {
                    return -ENOMEM;
                }
                self.altstack = (nsp, nsize, nf & SS_AUTODISARM);
            }
        }
        0
    }

    /// `rt_sigpending(set, sigsetsize)`: blocked signals pending on the
    /// calling thread or the process (Linux `do_sigpending`).
    fn sys_rt_sigpending(&mut self, set: u64, setsize: u64) -> i64 {
        if setsize > 8 {
            return -EINVAL;
        }
        let pend = (self.sig_pending | self.thread_pending) & self.sig_blocked;
        match self.copy_out(set, &pend.to_le_bytes()[..setsize as usize]) {
            Ok(_) => 0,
            Err(e) => e,
        }
    }

    /// `rt_sigqueueinfo(tgid, sig, uinfo)`. Linux rejects forged kernel
    /// codes (`si_code >= 0` or `SI_TKILL`) from anyone but the target
    /// itself with EPERM and forces `si_signo = sig`. Another process gets
    /// a plain kill in `syscall_entry` before dispatch (its siginfo is
    /// not carried across the scheduler yet).
    fn sys_rt_sigqueueinfo(&mut self, tgid: u64, sig: u64, uinfo: u64) -> i64 {
        let mut info = [0u8; 128];
        if let Err(e) = self.copy_in(uinfo, &mut info) {
            return e;
        }
        if sig > 64 {
            return -EINVAL;
        }
        let tgid = tgid as i64 as i32 as i64;
        let me = tgid == self.pid || tgid == self.vpid;
        let code = decode::i32_at(&info, 8);
        if !me && (code >= 0 || code == -6) {
            return -1; // EPERM
        }
        if !me {
            return if tgid <= 0 {
                -EINVAL
            } else {
                -crate::proc::ESRCH
            };
        }
        info[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
        let kill = SyscallArgs {
            nr: SYS_KILL,
            a1: tgid as u64,
            a2: sig,
            a3: 0,
            a4: 0,
            a5: 0,
            a6: 0,
        };
        let pending_before = self.sig_pending;
        let r = queue_self_signal(self, &kill);
        if r == 0 && sig != 0 && self.sig_pending != pending_before {
            self.sig_qinfo.retain(|e| e.0 != sig);
            self.sig_qinfo.push((sig, info));
        }
        r
    }

    fn sys_wait4(&mut self, wstatus_ptr: u64) -> i64 {
        let Some((cpid, code)) = self.last_child_status.take() else {
            return -10; // -ECHILD
        };
        if wstatus_ptr != 0 {
            let wstatus = linux_wait_status(code);
            if let Err(e) = self.copy_out(wstatus_ptr, &wstatus.to_le_bytes()) {
                return e;
            }
        }
        cpid
    }

    /// `waitid(idtype, id, infop, options)`; glibc >= 2.36 `posix_spawn`
    /// reaps a child whose exec failed with `waitid(P_PID, pid, NULL,
    /// WEXITED)`. Fills `siginfo_t` (SIGCHLD, CLD_EXITED/CLD_KILLED).
    fn sys_waitid(&mut self, idtype: u64, id: u64, infop: u64, options: u64) -> i64 {
        const P_ALL: u64 = 0;
        const P_PID: u64 = 1;
        const P_PGID: u64 = 2;
        const WNOHANG: u64 = 1;
        const WSTOPPED: u64 = 2;
        const WEXITED: u64 = 4;
        const WCONTINUED: u64 = 8;
        const WNOWAIT: u64 = 0x0100_0000;
        const WALL_CLONE_NOTHREAD: u64 = 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
        if options & !(WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT | WALL_CLONE_NOTHREAD)
            != 0
            || options & (WEXITED | WSTOPPED | WCONTINUED) == 0
            || idtype > 3
        {
            return -EINVAL;
        }
        let Some((cpid, code)) = self.last_child_status else {
            return -10; // ECHILD
        };
        let matches = match idtype {
            P_ALL => true,
            P_PID => id as i64 == cpid,
            P_PGID => id == 0 || id as i64 == self.pid,
            _ => false, // P_PIDFD: no pidfds are ever issued
        };
        if !matches {
            return if idtype == 3 { -EBADF } else { -10 };
        }
        if options & WEXITED == 0 {
            // Only exited children exist; nothing stopped/continued.
            return if options & WNOHANG != 0 { 0 } else { -10 };
        }
        if infop != 0 {
            let mut si = [0u8; 128];
            let (si_code, si_status) = if code & SIGNALED != 0 {
                (2i32, code & 0x7f) // CLD_KILLED
            } else {
                (1i32, code & 0xff) // CLD_EXITED
            };
            si[0..4].copy_from_slice(&17i32.to_le_bytes()); // SIGCHLD
            si[8..12].copy_from_slice(&si_code.to_le_bytes());
            si[16..20].copy_from_slice(&(cpid as i32).to_le_bytes());
            si[24..28].copy_from_slice(&si_status.to_le_bytes());
            if let Err(e) = self.copy_out(infop, &si) {
                return e;
            }
        }
        // Consumed either way: under WNOWAIT the zombie itself stays in the
        // scheduler, still waitable by a later wait.
        self.last_child_status = None;
        0
    }

    /// Read a user `loff_t` (NULL means "use the fd offset").
    fn read_loff(&self, ptr: u64) -> Result<Option<usize>, i64> {
        if ptr == 0 {
            return Ok(None);
        }
        let mut b = [0u8; 8];
        self.copy_in(ptr, &mut b)?;
        let v = i64::from_le_bytes(b);
        if v < 0 {
            return Err(-EINVAL);
        }
        Ok(Some(v as usize))
    }

    /// Shared core of `sendfile`/`copy_file_range`: copy up to `count` bytes
    /// from regular file `in_fd` (at `in_off` or its fd offset) to `out_fd`.
    /// `out_off` of `Some` writes positionally (out must be a regular file).
    fn splice_file(
        &mut self,
        in_fd: usize,
        in_off: Option<usize>,
        out_fd: usize,
        out_off: Option<usize>,
        count: u64,
    ) -> Result<(usize, usize, usize), i64> {
        let Some(Some(FdEntry::File {
            path: in_path,
            offset: in_cur,
            ..
        })) = self.fds.get(in_fd).cloned()
        else {
            return Err(match self.fds.get(in_fd) {
                Some(Some(_)) => -EINVAL,
                _ => -EBADF,
            });
        };
        if let Some(FdEntry::File {
            writable, offset, ..
        }) = self.fd_entry(out_fd)
        {
            if !writable {
                return Err(-EBADF);
            }
            if offset.append() {
                return Err(-EINVAL); // sendfile; copy_file_range checks its own EBADF
            }
        }
        let data = self.file_data("/", &in_path).map_err(|e| e.to_errno())?;
        let start = in_off.unwrap_or(in_cur.get());
        let n = data
            .len()
            .saturating_sub(start)
            .min(count as usize)
            .min(1 << 20);
        let mut chunk: Vec<u8> = alloc::vec![0u8; n];
        data.read_at(start, &mut chunk);
        drop(data);
        let out_end = match self.fds.get(out_fd).cloned() {
            Some(Some(FdEntry::File {
                path,
                offset,
                writable: true,
            })) => {
                let at = out_off.unwrap_or_else(|| offset.get());
                if n > 0 {
                    self.write_file_range(&path, at, &chunk)?;
                }
                at + n
            }
            Some(Some(FdEntry::File { .. })) | None | Some(None) => return Err(-EBADF),
            Some(Some(_)) if out_off.is_some() => return Err(-EINVAL),
            Some(Some(_)) => {
                let mut done = 0;
                while done < n {
                    match self.write_fd(out_fd, &chunk[done..]) {
                        Ok(0) => break,
                        Ok(w) => done += w,
                        Err(e) if done == 0 => return Err(e),
                        Err(_) => break,
                    }
                }
                return Ok((done, start + done, 0));
            }
        };
        Ok((n, start + n, out_end))
    }

    // Stable open-description order for regular-file transfers in either
    // direction. A duplicated description contributes exactly one lock.
    fn transfer_cursors(
        &self,
        input: Option<usize>,
        output: Option<usize>,
    ) -> (Option<FileOff>, Option<FileOff>) {
        let cursor = |fd| match self.fd_entry(fd) {
            Some(FdEntry::File { offset, .. }) => Some(offset.clone()),
            _ => None,
        };
        match (input.and_then(cursor), output.and_then(cursor)) {
            (Some(a), Some(b)) if Arc::ptr_eq(&a.0, &b.0) => (Some(a), None),
            (Some(a), Some(b)) if Arc::as_ptr(&a.0) > Arc::as_ptr(&b.0) => (Some(b), Some(a)),
            pair => pair,
        }
    }

    /// `sendfile(out_fd, in_fd, *offset, count)`.
    fn sys_sendfile(&mut self, out_fd: usize, in_fd: usize, off_ptr: u64, count: u64) -> i64 {
        let in_off = match self.read_loff(off_ptr) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let out_is_file = matches!(self.fds.get(out_fd), Some(Some(FdEntry::File { .. })));
        // Never hold a position spinlock while writing to a pipe or socket.
        let (first, second) = if out_is_file {
            self.transfer_cursors(in_off.is_none().then_some(in_fd), Some(out_fd))
        } else {
            (None, None)
        };
        let _first = first.as_ref().map(|c| c.0.write_lock.lock());
        let _second = second.as_ref().map(|c| c.0.write_lock.lock());
        match self.splice_file(in_fd, in_off, out_fd, None, count) {
            Ok((n, in_end, out_end)) => {
                if off_ptr != 0 {
                    if let Err(e) = self.copy_out(off_ptr, &(in_end as i64).to_le_bytes()) {
                        return e;
                    }
                } else {
                    self.set_fd_offset(in_fd, in_end);
                }
                if out_is_file {
                    self.set_fd_offset(out_fd, out_end);
                }
                n as i64
            }
            Err(e) => e,
        }
    }

    /// `copy_file_range(fd_in, *off_in, fd_out, *off_out, len, flags)`.
    fn sys_copy_file_range(&mut self, args: &SyscallArgs) -> i64 {
        let (in_fd, in_ptr, out_fd, out_ptr) =
            (args.a1 as usize, args.a2, args.a3 as usize, args.a4);
        if args.a6 != 0 {
            return -EINVAL;
        }
        // Linux resolves both descriptors (EBADF) before reading the
        // offsets (EFAULT).
        for fd in [in_fd, out_fd] {
            if !matches!(self.fds.get(fd), Some(Some(_))) {
                return -EBADF;
            }
        }
        let (in_off, out_off) = match (self.read_loff(in_ptr), self.read_loff(out_ptr)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => return e,
        };
        for fd in [in_fd, out_fd] {
            match self.fds.get(fd) {
                Some(Some(FdEntry::File { .. })) => {}
                Some(Some(_)) => return -EINVAL,
                _ => return -EBADF,
            }
        }
        if self.append_destination(out_fd) {
            return -EBADF;
        }
        let (first, second) = self.transfer_cursors(
            in_off.is_none().then_some(in_fd),
            out_off.is_none().then_some(out_fd),
        );
        let _first = first.as_ref().map(|c| c.0.write_lock.lock());
        let _second = second.as_ref().map(|c| c.0.write_lock.lock());
        let paths = (self.fd_path(in_fd), self.fd_path(out_fd));
        if let (Some(a), Some(b)) = &paths {
            if a == b {
                let (
                    Some(Some(FdEntry::File { offset: ic, .. })),
                    Some(Some(FdEntry::File { offset: oc, .. })),
                ) = (self.fds.get(in_fd), self.fds.get(out_fd))
                else {
                    return -EBADF;
                };
                let (i, o, len) = (
                    in_off.unwrap_or(ic.get()),
                    out_off.unwrap_or(oc.get()),
                    args.a5 as usize,
                );
                if i < o.saturating_add(len) && o < i.saturating_add(len) {
                    return -EINVAL;
                }
            }
        }
        match self.splice_file(
            in_fd,
            in_off,
            out_fd,
            Some(out_off.unwrap_or_else(|| match self.fds.get(out_fd) {
                Some(Some(FdEntry::File { offset, .. })) => offset.get(),
                _ => 0,
            })),
            args.a5,
        ) {
            Ok((n, in_end, out_end)) => {
                for (ptr, fd, end) in [(in_ptr, in_fd, in_end), (out_ptr, out_fd, out_end)] {
                    if ptr != 0 {
                        if let Err(e) = self.copy_out(ptr, &(end as i64).to_le_bytes()) {
                            return e;
                        }
                    } else {
                        self.set_fd_offset(fd, end);
                    }
                }
                n as i64
            }
            Err(e) => e,
        }
    }

    /// `splice(fd_in, *off_in, fd_out, *off_out, len, flags)`: one side must
    /// be a pipe (Linux `do_splice`). Pipe bytes are drained only after they
    /// reach the destination, so a failed write loses nothing. A blocking
    /// splice from an empty pipe with live writers is retried by `dispatch`.
    fn sys_splice(&mut self, args: &SyscallArgs) -> i64 {
        // SPLICE_F_NONBLOCK (2) is honored by the blocking retry in dispatch.
        let (in_fd, in_ptr, out_fd, out_ptr, len, flags) = (
            args.a1 as usize,
            args.a2,
            args.a3 as usize,
            args.a4,
            args.a5,
            args.a6,
        );
        if flags & !0xf != 0 {
            return -EINVAL;
        }
        let (Some(Some(src)), Some(Some(dst))) =
            (self.fds.get(in_fd).cloned(), self.fds.get(out_fd).cloned())
        else {
            return -EBADF;
        };
        match (&src, &dst) {
            (FdEntry::PipeRead(pipe), _) => {
                if in_ptr != 0 {
                    return -29; // ESPIPE
                }
                if let FdEntry::PipeWrite(o) = &dst {
                    if out_ptr != 0 {
                        return -29;
                    }
                    return pipe_transfer::splice(pipe, o, len as usize);
                }
                let out_off = match &dst {
                    FdEntry::File { .. } => match self.read_loff(out_ptr) {
                        Ok(v) => v,
                        Err(e) => return e,
                    },
                    FdEntry::PipeRead(_) => return -EBADF,
                    _ if out_ptr != 0 => return -29,
                    _ => None,
                };
                if len == 0 {
                    return 0;
                }
                if let FdEntry::File {
                    writable, offset, ..
                } = &dst
                {
                    if !writable {
                        return -EBADF;
                    }
                    if offset.append() {
                        return -EINVAL;
                    }
                }
                let chunk: Vec<u8> = {
                    let p = pipe.lock();
                    if p.data.is_empty() {
                        return if p.writers == 0 { 0 } else { -EAGAIN };
                    }
                    let n = p.data.len().min(len as usize).min(1 << 16);
                    p.data.iter().take(n).copied().collect()
                };
                let wrote = match dst {
                    FdEntry::File {
                        path,
                        offset,
                        writable: true,
                    } => {
                        let at = out_off.unwrap_or_else(|| offset.get());
                        if let Err(e) = self.write_file_range(&path, at, &chunk) {
                            return e;
                        }
                        if out_ptr != 0 {
                            if let Err(e) =
                                self.copy_out(out_ptr, &((at + chunk.len()) as i64).to_le_bytes())
                            {
                                return e;
                            }
                        } else {
                            self.set_fd_offset(out_fd, at + chunk.len());
                        }
                        chunk.len()
                    }
                    FdEntry::File { .. } => return -EBADF,
                    _ => match self.write_fd(out_fd, &chunk) {
                        Ok(w) => w,
                        Err(e) => return e,
                    },
                };
                pipe.lock().data.drain(..wrote);
                wrote as i64
            }
            (_, FdEntry::PipeWrite(_)) => {
                if out_ptr != 0 {
                    return -29;
                }
                if !matches!(src, FdEntry::File { .. }) {
                    return -EINVAL;
                }
                let in_off = match self.read_loff(in_ptr) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                // A pipe holds at most 16 pages (Linux default pipe size).
                match self.splice_file(in_fd, in_off, out_fd, None, len.min(1 << 16)) {
                    Ok((n, in_end, _)) => {
                        if in_ptr != 0 {
                            if let Err(e) = self.copy_out(in_ptr, &(in_end as i64).to_le_bytes()) {
                                return e;
                            }
                        } else {
                            self.set_fd_offset(in_fd, in_end);
                        }
                        n as i64
                    }
                    Err(e) => e,
                }
            }
            _ => -EINVAL,
        }
    }

    /// User-visible name of an fd path (a handle key shows its current
    /// name), and whether the file has been unlinked.
    fn fd_name(&self, path: &str) -> (String, bool) {
        if path.starts_with(crate::vfs::HANDLE_PREFIX) {
            if let Some(n) = self.vfs.handle_name(path) {
                return n;
            }
        }
        (String::from(path), false)
    }

    fn fd_path(&self, fd: usize) -> Option<String> {
        match self.fds.get(fd) {
            Some(Some(FdEntry::File { path, .. })) => Some(path.clone()),
            _ => None,
        }
    }

    fn append_destination(&self, fd: usize) -> bool {
        matches!(self.fd_entry(fd), Some(FdEntry::File { offset, .. }) if offset.append())
    }

    fn set_fd_offset(&mut self, fd: usize, to: usize) {
        if let Some(Some(FdEntry::File { offset, .. })) = self.fds.get(fd) {
            offset.set(to);
        }
    }

    fn sys_pread64(&self, fd: usize, buf_ptr: u64, count: u64, offset: u64) -> i64 {
        let Some(Some(FdEntry::File { path, .. })) = self.fds.get(fd) else {
            return -EBADF;
        };
        if let Err(e) = argcheck::file_pos(offset) {
            return e;
        }
        let data = match self.file_data("/", path) {
            Ok(d) => d,
            Err(e) => return e.to_errno(),
        };
        let off = offset as usize;
        if off >= data.len() {
            return 0;
        }
        let n = (count as usize).min(data.len() - off);
        self.copy_out_file(buf_ptr, &data, off, n)
            .map(|()| n as i64)
            .unwrap_or_else(|e| e)
    }

    fn sys_pwrite64(&mut self, fd: usize, buf_ptr: u64, count: u64, offset: u64) -> i64 {
        let Some(Some(FdEntry::File {
            path,
            writable,
            offset: cursor,
        })) = self.fds.get(fd).cloned()
        else {
            return -EBADF;
        };
        if !writable {
            return -EBADF;
        }
        if let Err(e) = argcheck::file_pos(offset) {
            return e;
        }
        let len = (count as usize).min(64 * 1024);
        match self.write_file_range_from_user(
            &path,
            (!cursor.append()).then_some(offset as usize),
            buf_ptr,
            len,
            None,
        ) {
            Ok(_) => len as i64,
            Err(e) => e,
        }
    }

    fn sys_dup(&mut self, oldfd: usize) -> i64 {
        let Some(Some(entry)) = self.fds.get(oldfd).cloned() else {
            return -EBADF;
        };
        match self.alloc_fd(entry) {
            Ok(fd) => {
                if let Some(FdEntry::PipeWrite(pipe)) = self.fd_entry(fd) {
                    pipe.lock().writers += 1;
                }
                fd as i64
            }
            Err(e) => e,
        }
    }

    fn sys_dup2(&mut self, oldfd: usize, newfd: usize) -> i64 {
        if newfd >= MAX_FDS {
            return -EBADF;
        }
        let Some(Some(entry)) = self.fds.get(oldfd).cloned() else {
            return -EBADF;
        };
        if oldfd == newfd {
            return newfd as i64;
        }
        if self.fd_entry(newfd).is_some() {
            let _ = self.close_fd(newfd);
        }
        if let FdEntry::PipeWrite(pipe) = &entry {
            pipe.lock().writers += 1;
        }
        if let Err(entry) = self.fds.install(newfd, entry) {
            if let FdEntry::PipeWrite(pipe) = &entry {
                let mut p = pipe.lock();
                p.writers = p.writers.saturating_sub(1);
            }
            return -ENFILE;
        }
        self.set_cloexec(newfd, false);
        newfd as i64
    }

    fn rename_base(&self, dirfd: i64, path: &str) -> Result<&str, i64> {
        if path.starts_with('/') || dirfd as i32 == -100 {
            return Ok(&self.cwd);
        }
        match self.fds.get(dirfd as i32 as usize).and_then(Option::as_ref) {
            Some(FdEntry::File { path, .. }) if self.vfs.is_dir("/", path) => Ok(path),
            Some(FdEntry::Path(d)) if matches!(d.object, PathObject::ProcDirectory { .. }) => {
                Err(-ENOENT)
            }
            Some(_) => Err(-20),
            None => Err(-EBADF),
        }
    }
    fn sys_renameat2(
        &mut self,
        olddirfd: i64,
        old_ptr: u64,
        newdirfd: i64,
        new_ptr: u64,
        flags: u64,
    ) -> i64 {
        if flags & !1 != 0 {
            return -EINVAL;
        }
        let old = match self.read_user_cstr(old_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let new = match self.read_user_cstr(new_ptr) {
            Ok(p) => p,
            Err(e) => return e,
        };
        self.rename_at_raw(olddirfd, &old, newdirfd, &new, flags == 1)
    }

    fn rename_at_raw(
        &mut self,
        oldfd: i64,
        old: &str,
        newfd: i64,
        new: &str,
        noreplace: bool,
    ) -> i64 {
        if let (Some(src), Some(dst)) = (self.at_pin(oldfd, old), self.at_pin(newfd, new)) {
            let op = crate::vfs::DirectoryMutation::Rename(dst, new, noreplace);
            return self
                .vfs
                .mutate_at_directory(src, old, op)
                .map_or_else(|e| e.to_errno(), |()| 0);
        }
        // Keep both suffixes intact. CowVfs::rename walks each parent and
        // deliberately does not follow a symlink in the final component.
        let join = |fd, raw: &str| -> Result<String, i64> {
            let base = self.rename_base(fd, raw)?;
            if raw.is_empty() {
                return Err(-2);
            }
            Ok(if raw.starts_with('/') {
                String::from(raw)
            } else {
                alloc::format!("{base}/{raw}")
            })
        };
        let old = match join(oldfd, old) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let new = match join(newfd, new) {
            Ok(p) => p,
            Err(e) => return e,
        };
        self.vfs
            .rename("/", &old, &new, noreplace)
            .map(|()| 0)
            .unwrap_or_else(|e| e.to_errno())
    }

    fn local_pair(&mut self, cloexec: bool) -> Result<(usize, usize), i64> {
        self.local_pair_kind(cloexec, false, false)
    }

    fn local_pair_kind(
        &mut self,
        cloexec: bool,
        stream: bool,
        nonblock: bool,
    ) -> Result<(usize, usize), i64> {
        let ka = KOBJS.charge(1).map_err(|_| -ENFILE)?;
        let kb = KOBJS.charge(1).map_err(|_| -ENFILE)?;
        let nb = || Arc::new(core::sync::atomic::AtomicBool::new(nonblock));
        let a = Arc::new(pipe_wake::PipeCell::new(VecDeque::new()));
        let b = Arc::new(pipe_wake::PipeCell::new(VecDeque::new()));
        let (la, lb) = Link::pair(Arc::downgrade(&b), Arc::downgrade(&a));
        la.lock().kobj = Some(ka);
        lb.lock().kobj = Some(kb);
        let (first, second) = self.alloc_fd_pair(
            FdEntry::Local(LocalSocket {
                portable_private: true,
                pair_identity: Some(Arc::new(())),
                inbox: a.clone(),
                link: la,
                stream,
                nonblocking: nb(),
                unix: None,
            }),
            FdEntry::Local(LocalSocket {
                portable_private: true,
                pair_identity: Some(Arc::new(())),
                inbox: b,
                link: lb,
                stream,
                nonblocking: nb(),
                unix: None,
            }),
        )?;
        self.set_cloexec(first, cloexec);
        self.set_cloexec(second, cloexec);
        Ok((first, second))
    }

    fn sys_socketpair(&mut self, domain: u64, kind: u64, protocol: u64, ptr: u64) -> i64 {
        if let Err(e) = argcheck::socketpair_domain(domain) {
            return e;
        }
        if protocol != 0 {
            return -93;
        }
        if kind & !(O_CLOEXEC | 0x800 | 0xf) != 0 {
            return -EINVAL;
        }
        // SOCK_STREAM (1), SOCK_DGRAM (2) or SOCK_SEQPACKET (5); tokio's
        // signal driver uses stream.
        let stream = match kind & 0xf {
            1 => true,
            2 | 5 => false,
            _ => return -94,
        };
        let (a, b) = match self.local_pair_kind(kind & O_CLOEXEC != 0, stream, kind & 0x800 != 0) {
            Ok(pair) => pair,
            Err(e) => return e,
        };
        let mut bytes = [0; 8];
        bytes[..4].copy_from_slice(&(a as i32).to_le_bytes());
        bytes[4..].copy_from_slice(&(b as i32).to_le_bytes());
        if let Err(e) = self.copy_out(ptr, &bytes) {
            let _ = self.close_fd(a);
            let _ = self.close_fd(b);
            return e;
        }
        0
    }

    fn sys_sendto(
        &mut self,
        fd: usize,
        buf_ptr: u64,
        len: u64,
        flags: u64,
        addr: u64,
        alen: u64,
    ) -> i64 {
        if matches!(self.fds.get(fd), Some(Some(FdEntry::Local(_)))) {
            if flags & !(0x4000 | 0x40 | 0x80) != 0 {
                return -95;
            }
            return self.sys_write(fd as u64, buf_ptr, len);
        }
        self.sys_inet_sendto(fd, buf_ptr, len, flags, addr, alen)
    }

    fn sys_recvfrom(
        &mut self,
        fd: usize,
        buf_ptr: u64,
        len: u64,
        flags: u64,
        addr: u64,
        alen: u64,
    ) -> i64 {
        if let Some(Some(FdEntry::Local(sock))) = self.fds.get(fd) {
            if flags & !(2 | 32 | 0x40) != 0 {
                return -95;
            }
            if sock.stream && flags & 32 == 0 {
                return self.local_stream_recv(fd, buf_ptr, (len as usize).min(PACKET_MAX), flags);
            }
            // SOCK_SEQPACKET: like Linux `unix_dgram_recvmsg`, a record whose
            // copy faults is still dequeued.
            let mut buf = alloc::vec![0; (len as usize).min(PACKET_MAX)];
            let (n, from) = match sock.recv_from(&mut buf, flags) {
                Ok(r) => r,
                Err(e) => return e,
            };
            let copied = n.min(buf.len());
            if copied != 0 {
                if let Err(e) = self.copy_out(buf_ptr, &buf[..copied]) {
                    return e;
                }
            }
            if addr != 0 {
                if let Err(e) = self.put_sender(addr, alen, from.as_deref()) {
                    return e;
                }
            }
            return n as i64;
        }
        self.sys_inet_recvfrom(fd, buf_ptr, len, flags, addr, alen)
    }

    /// Read a user iovec array (Linux `import_iovec`): more than UIO_MAXIOV
    /// entries is `too_many`, an unreadable array EFAULT, and the summed
    /// length must fit in `ssize_t` (EINVAL).
    fn import_iovecs(&self, iov_ptr: u64, cnt: u64, too_many: i64) -> Result<Vec<(u64, u64)>, i64> {
        if cnt > 1024 {
            return Err(too_many);
        }
        let mut raw = alloc::vec![0u8; cnt as usize * 16];
        self.copy_in(iov_ptr, &mut raw)?;
        let mut total = 0u64;
        let mut out = Vec::with_capacity(cnt as usize);
        for iov in raw.chunks_exact(16) {
            let base = decode::u64_at(&iov, 0);
            let len = decode::u64_at(&iov, 8);
            total = total
                .checked_add(len)
                .filter(|&t| t <= i64::MAX as u64)
                .ok_or(-EINVAL)?;
            out.push((base, len));
        }
        Ok(out)
    }

    /// Copy `bytes` to logical offset `off` of an iovec list, page-chunked;
    /// returns how many landed before the first fault and its errno.
    fn scatter_out(&self, iovs: &[(u64, u64)], mut off: usize, bytes: &[u8]) -> (usize, i64) {
        let mut done = 0;
        for &(base, len) in iovs {
            let len = len as usize;
            if off >= len {
                off -= len;
                continue;
            }
            let take = (len - off).min(bytes.len() - done);
            let (got, e) =
                self.copy_out_prefix(base.wrapping_add(off as u64), &bytes[done..done + take]);
            done += got;
            if e != 0 {
                return (done, e);
            }
            off = 0;
            if done == bytes.len() {
                break;
            }
        }
        (done, 0)
    }

    /// recvmsg(2) on an AF_UNIX socketpair: scatter into `msg_iov`, deliver
    /// SCM_RIGHTS into `msg_control` (MSG_CTRUNC when it does not fit), and
    /// keep stream bytes that fail to reach user memory queued.
    fn sys_recvmsg(&mut self, fd: usize, msg_ptr: u64, flags: u64) -> i64 {
        const MSG_PEEK: u64 = 2;
        const MSG_CTRUNC: u32 = 8;
        const MSG_TRUNC: u64 = 0x20;
        const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
        let sock = match self.fds.get(fd) {
            Some(Some(FdEntry::Local(s))) => s.clone(),
            Some(Some(FdEntry::Reset)) => return -ECONNRESET,
            Some(Some(FdEntry::Socket(_))) => return self.sys_inet_recvmsg(fd, msg_ptr, flags),
            Some(Some(_)) => return -88, // ENOTSOCK
            _ => return -EBADF,
        };
        if flags & 1 != 0 {
            return -EOPNOTSUPP; // MSG_OOB
        }
        let mut hdr = [0u8; 56];
        if let Err(e) = self.copy_in(msg_ptr, &mut hdr) {
            return e;
        }
        let word = |o: usize| decode::u64_at(&hdr, o);
        let (iov_ptr, iov_cnt, ctl_ptr, ctl_len) = (word(16), word(24), word(32), word(40));
        let iovs = match self.import_iovecs(iov_ptr, iov_cnt, -90) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let total = iovs.iter().map(|&(_, l)| l).sum::<u64>().min(1 << 20) as usize;
        let mut err = -EFAULT;
        let mut msg_flags = 0u32;
        let mut from = None;
        let (n, rights) = if sock.stream {
            match sock.recv_stream_to(total, flags & MSG_PEEK, |off, bytes| {
                let (got, e) = self.scatter_out(&iovs, off, bytes);
                if e != 0 {
                    err = e;
                }
                got
            }) {
                Ok((Some(n), r)) => (n as i64, r),
                Ok((None, r)) => {
                    release_rights(r);
                    return err;
                }
                Err(e) => return e,
            }
        } else {
            match sock.recv_record_to(total, flags & MSG_PEEK, |bytes| {
                let (got, e) = self.scatter_out(&iovs, 0, bytes);
                if e != 0 {
                    err = e;
                }
                got == bytes.len()
            }) {
                Ok((false, _, _, r, _)) => {
                    release_rights(r);
                    return err;
                }
                Ok((true, n, full, r, f)) => {
                    if full > n {
                        msg_flags |= MSG_TRUNC as u32;
                    }
                    from = f;
                    ((if flags & MSG_TRUNC != 0 { full } else { n }) as i64, r)
                }
                Err(e) => return e,
            }
        };
        let ctl_out =
            match self.deliver_rights(rights, ctl_ptr, ctl_len, flags & MSG_CMSG_CLOEXEC != 0) {
                Ok((used, truncated)) => {
                    if truncated {
                        msg_flags |= MSG_CTRUNC;
                    }
                    used
                }
                Err(e) => return e,
            };
        // Linux `___sys_recvmsg`: the source address only when msg_name is
        // set (msg_namelen 0 for an unnamed sender); then controllen, flags.
        let name_ptr = word(0);
        if name_ptr != 0 {
            // msg_namelen comes from the header already fetched: re-reading
            // it from user memory was a double fetch (K-b1 ledger, syz).
            let avail = i32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
            if let Err(e) = self.put_sender_avail(name_ptr, msg_ptr + 8, avail, from.as_deref()) {
                return e;
            }
        }
        if self.copy_out(msg_ptr + 40, &ctl_out.to_le_bytes()).is_err()
            || self
                .copy_out(msg_ptr + 48, &msg_flags.to_le_bytes())
                .is_err()
        {
            return -EFAULT;
        }
        n
    }

    /// Install received SCM_RIGHTS like Linux `scm_detach_fds`: as many as
    /// fit in the control buffer (and the fd table) become new descriptors,
    /// the rest are dropped with MSG_CTRUNC. Returns (controllen, truncated).
    fn deliver_rights(
        &mut self,
        rights: Vec<FdEntry>,
        ctl_ptr: u64,
        ctl_len: u64,
        cloexec: bool,
    ) -> Result<(u64, bool), i64> {
        if rights.is_empty() {
            return Ok((0, false));
        }
        let fit = if ctl_len < 16 {
            0
        } else {
            ((ctl_len - 16) / 4) as usize
        };
        let mut truncated = rights.len() > fit;
        let mut fds = Vec::new();
        let mut rest = Vec::new();
        for e in rights {
            if fds.len() < fit && !truncated_slot(&self.fds) {
                match self.alloc_fd(e) {
                    Ok(fd) => {
                        self.set_cloexec(fd, cloexec);
                        fds.push(fd);
                    }
                    Err(_) => truncated = true,
                }
            } else {
                rest.push(e);
            }
        }
        release_rights(rest);
        if fds.is_empty() {
            return Ok((0, truncated));
        }
        let len = 16 + 4 * fds.len();
        let mut cmsg = alloc::vec![0u8; len];
        cmsg[0..8].copy_from_slice(&(len as u64).to_le_bytes());
        cmsg[8..12].copy_from_slice(&1i32.to_le_bytes()); // SOL_SOCKET
        cmsg[12..16].copy_from_slice(&1i32.to_le_bytes()); // SCM_RIGHTS
        for (i, fd) in fds.iter().enumerate() {
            cmsg[16 + 4 * i..20 + 4 * i].copy_from_slice(&(*fd as i32).to_le_bytes());
        }
        if let Err(e) = self.copy_out(ctl_ptr, &cmsg) {
            for fd in fds {
                let _ = self.close_fd(fd);
            }
            return Err(e);
        }
        let space = 16 + ((4 * fds.len() as u64 + 7) & !7);
        Ok((space.min(ctl_len), truncated))
    }

    /// sendmmsg(2), like Linux `__sys_sendmmsg`: each `mmsghdr` is sent as
    /// a sendmsg and its `msg_len` filled in. An error on the first message
    /// is returned; after that the count sent so far (glibc's DNS stub
    /// sends its A and AAAA queries this way).
    fn sys_sendmmsg(&mut self, fd: usize, vec: u64, vlen: u64, flags: u64) -> i64 {
        const MMSGHDR: u64 = 64;
        let vlen = vlen.min(1024); // UIO_MAXIOV
        match self.fds.get(fd) {
            Some(Some(FdEntry::Local(_) | FdEntry::Socket(_) | FdEntry::Reset)) => {}
            Some(Some(_)) => return -88, // ENOTSOCK
            _ => return -EBADF,
        }
        let mut sent = 0u64;
        while sent < vlen {
            let hdr = vec.wrapping_add(sent * MMSGHDR);
            let r = self.sys_sendmsg(fd, hdr, flags);
            if r < 0 {
                return if sent == 0 { r } else { sent as i64 };
            }
            if let Err(e) = self.copy_out(hdr + 56, &(r as u32).to_le_bytes()) {
                return if sent == 0 { e } else { sent as i64 };
            }
            sent += 1;
        }
        sent as i64
    }

    /// sendmsg(2) on an AF_UNIX socketpair: gather `msg_iov`, attach
    /// SCM_RIGHTS from `msg_control` (SCM_CREDENTIALS is accepted and
    /// ignored), and send as one write.
    fn sys_sendmsg(&mut self, fd: usize, msg_ptr: u64, flags: u64) -> i64 {
        let sock = match self.fds.get(fd) {
            Some(Some(FdEntry::Local(s))) => s.clone(),
            Some(Some(FdEntry::Reset)) => return -ECONNRESET,
            Some(Some(FdEntry::Socket(_))) => return self.sys_inet_sendmsg(fd, msg_ptr, flags),
            Some(Some(_)) => return -88, // ENOTSOCK
            _ => return -EBADF,
        };
        if flags & 1 != 0 {
            return -EOPNOTSUPP; // MSG_OOB
        }
        let mut hdr = [0u8; 56];
        if let Err(e) = self.copy_in(msg_ptr, &mut hdr) {
            return e;
        }
        let word = |o: usize| decode::u64_at(&hdr, o);
        let namelen = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let (iov_ptr, iov_cnt, ctl_ptr, ctl_len) = (word(16), word(24), word(32), word(40));
        let iovs = match self.import_iovecs(iov_ptr, iov_cnt, -90) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if namelen != 0 && sock.stream {
            return -106; // EISCONN: a socketpair end is connected
        }
        // Control messages (Linux `__scm_send`).
        let mut rights = Vec::new();
        if ctl_len != 0 {
            if ctl_len > 64 * 1024 {
                return -105; // ENOBUFS
            }
            let mut ctl = alloc::vec![0u8; ctl_len as usize];
            if let Err(e) = self.copy_in(ctl_ptr, &mut ctl) {
                return e;
            }
            let mut off = 0usize;
            loop {
                let c = match decode::cmsg_next(&ctl, &mut off) {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(()) => return -EINVAL,
                };
                if c.level == 1 {
                    match c.kind {
                        1 => {
                            for ch in ctl.get(c.data.clone()).unwrap_or(&[]).chunks_exact(4) {
                                let n = decode::i32_at(ch, 0);
                                let Some(Some(e)) =
                                    usize::try_from(n).ok().and_then(|n| self.fds.get(n))
                                else {
                                    return -EBADF;
                                };
                                rights.push(e.clone());
                            }
                            if rights.len() > 253 {
                                return -EINVAL; // SCM_MAX_FD
                            }
                        }
                        2 if c.data.len() == 12 => {}
                        _ => return -EINVAL,
                    }
                }
            }
        }
        let total: u64 = iovs.iter().map(|&(_, l)| l).sum();
        if !sock.stream && total > PACKET_MAX as u64 {
            return -90; // EMSGSIZE
        }
        let cap = (total as usize).min(PACKET_MAX);
        let mut bytes = Vec::with_capacity(cap);
        for &(base, len) in &iovs {
            let take = (len as usize).min(cap - bytes.len());
            if take == 0 {
                continue;
            }
            let at = bytes.len();
            bytes.resize(at + take, 0);
            if let Err(e) = self.copy_in(base, &mut bytes[at..]) {
                return e;
            }
        }
        if sock.stream && bytes.is_empty() {
            return 0; // a stream send of 0 bytes carries no rights
        }
        let r = if rights.is_empty() {
            sock.send(&bytes)
        } else {
            sock.send_rights(&bytes, rights)
        };
        r.map(|n| n as i64).unwrap_or_else(|e| e)
    }

    /// preadv/preadv2(2): positional scatter read of a regular file. A fault
    /// returns the bytes read so far (EFAULT if none), like Linux.
    fn sys_preadv(
        &mut self,
        fd: usize,
        iov_ptr: u64,
        cnt: u64,
        pos: u64,
        flags: u64,
        v2: bool,
    ) -> i64 {
        if flags & !0x1f != 0 {
            return -EOPNOTSUPP;
        }
        if v2 && pos as i64 == -1 {
            return self.sys_readv(fd as u64, iov_ptr, cnt);
        }
        let path = match self.fds.get(fd) {
            Some(Some(FdEntry::File { path, .. })) => path.clone(),
            Some(Some(_)) => return -29, // ESPIPE
            _ => return -EBADF,
        };
        if (pos as i64) < 0 {
            return -EINVAL;
        }
        let iovs = match self.import_iovecs(iov_ptr, cnt, -EINVAL) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let data = match self.file_data("/", &path) {
            Ok(d) => d,
            Err(e) => return e.to_errno(),
        };
        let mut off = pos as usize;
        let mut total = 0usize;
        for (base, len) in iovs {
            let mut done = 0usize;
            let want = (len as usize).min(data.len().saturating_sub(off));
            while done < want {
                let at = base.wrapping_add(done as u64);
                let chunk = ((PAGE_SIZE - (at & (PAGE_SIZE - 1))) as usize).min(want - done);
                if let Err(e) = self.copy_out_file(at, &data, off, chunk) {
                    return if total + done > 0 {
                        (total + done) as i64
                    } else {
                        e
                    };
                }
                done += chunk;
                off += chunk;
            }
            total += done;
            if done < len as usize {
                break; // end of file
            }
        }
        total as i64
    }

    /// pwritev/pwritev2(2): positional gather write to a regular file. A
    /// fault writes what was gathered before it (EFAULT if nothing).
    fn sys_pwritev(
        &mut self,
        fd: usize,
        iov_ptr: u64,
        cnt: u64,
        pos: u64,
        flags: u64,
        v2: bool,
    ) -> i64 {
        if flags & !0x1f != 0 {
            return -EOPNOTSUPP;
        }
        if v2 && pos as i64 == -1 {
            return self.writev_current(fd as u64, iov_ptr, cnt, flags & 0x10 != 0);
        }
        let (path, cursor) = match self.fd_entry(fd).cloned() {
            Some(FdEntry::File {
                path,
                offset,
                writable: true,
            }) => (path, offset),
            Some(FdEntry::File { .. }) | None => return -EBADF,
            Some(_) => return -ESPIPE,
        };
        if (pos as i64) < 0 {
            return -EINVAL;
        }
        let iovs = match self.import_iovecs(iov_ptr, cnt, -EINVAL) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let bytes = gather_write_prefix(iovs.into_iter().map(Ok), |at, dst| self.copy_in(at, dst));
        self.publish_writev(&path, &cursor, Some(pos as usize), flags & 0x10 != 0, bytes)
    }

    fn publish_writev(
        &mut self,
        path: &str,
        cursor: &FileOff,
        position: Option<usize>,
        append: bool,
        bytes: Result<Vec<u8>, i64>,
    ) -> i64 {
        let bytes = match bytes {
            Ok(v) if v.is_empty() => return 0,
            Ok(v) => v,
            Err(e) => return e,
        };
        let written = match position {
            Some(pos) => {
                self.write_scalar_range(path, (!(append || cursor.append())).then_some(pos), &bytes)
            }
            None => self.write_current_range(path, cursor, append, &bytes),
        };
        match written {
            Ok(_) => bytes.len() as i64,
            Err(e) => e,
        }
    }
}

/// Stage one contiguous logical prefix across vectors, stopping at the first
/// fault or the scalar write limit. Never publish a partly copied page.
fn gather_write_prefix(
    iovs: impl Iterator<Item = Result<(u64, u64), i64>>,
    mut copy: impl FnMut(u64, &mut [u8]) -> Result<(), i64>,
) -> Result<Vec<u8>, i64> {
    const LIMIT: usize = 64 * 1024;
    let mut bytes = Vec::new();
    let result = (|| {
        for iov in iovs {
            let (base, len) = iov?;
            let take = (len as usize).min(LIMIT - bytes.len());
            let mut done = 0;
            while done < take {
                let at = base.checked_add(done as u64).ok_or(-EFAULT)?;
                let chunk = ((PAGE_SIZE - at % PAGE_SIZE) as usize).min(take - done);
                let start = bytes.len();
                bytes.try_reserve(chunk).map_err(|_| -ENOMEM)?;
                bytes.resize(start + chunk, 0);
                if let Err(e) = copy(at, &mut bytes[start..]) {
                    bytes.truncate(start);
                    return Err(e);
                }
                done += chunk;
            }
            if bytes.len() == LIMIT {
                break;
            }
        }
        Ok(())
    })();
    if bytes.is_empty() {
        result?;
    }
    Ok(bytes)
}

/// The fd table is full (no slot for another received descriptor).
fn truncated_slot(fds: &[Option<FdEntry>]) -> bool {
    fds.iter().all(|s| s.is_some())
}

pub(crate) mod argcheck;
mod capture_plan;
mod decode;
mod dock;
mod futex_shared;
mod inet_sys;
mod mount_sys;
mod pipe_serial;
mod pipe_transfer;
mod pipe_wake;
pub(crate) mod prctl;
mod proc_path_display;
#[cfg(test)]
mod layout_tests;
#[cfg(test)]
mod errno_tests;
#[cfg(test)]
mod early_errno_tests;
mod procself;
mod shm_anon;
pub(crate) mod shm_file;
mod tasks;
mod unix_sys;
pub(crate) mod vma_list;
pub(crate) use inet_sys::attach_external as attach_external_nic;
pub(crate) use inet_sys::external_dns;
pub(crate) use inet_sys::nic_poll_arms;
use mount_sys::{SYS_MOUNT, SYS_MOUNT_SETATTR, SYS_OPENAT2, SYS_PIVOT_ROOT, SYS_UMOUNT2};
pub(crate) use tasks::PIDS_AUDIT_MISMATCH;
pub use tasks::{LOST_WAKES, OVERSLEEPS, preempt_hook, sched_counters};
pub(crate) use tasks::{idle_spins, idle_wakes, user_overlap};

/// THREAD-SMP thread leases are on (`tasks::lease`).
pub(crate) fn thread_leases_enabled() -> bool {
    tasks::lease::ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

/// `take` miss counters (diagnostic).
pub(crate) fn thread_lease_miss() -> [u64; 16] {
    let load = |a: &core::sync::atomic::AtomicU64| a.load(core::sync::atomic::Ordering::Relaxed);
    let mut r = [0; 16];
    let src = tasks::lease::MISS.iter().chain(&tasks::lease::NRS);
    for (d, s) in r.iter_mut().zip(src) {
        *d = load(s);
    }
    r
}

/// THREAD-SMP step 4 gate: Ring 0 delay (ns) a leasing CPU spins before
/// handing a lease back, and leases reclaimed by teardown/freeze so far.
pub(crate) fn thread_lease_set_merge_delay(ns: u64) {
    tasks::lease::MERGE_DELAY_NS.store(ns, core::sync::atomic::Ordering::Relaxed);
}
pub(crate) fn thread_lease_reclaimed() -> u64 {
    tasks::lease::RECLAIMED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Thread leases taken and merged back by an unresolved fault so far.
pub(crate) fn thread_lease_counts() -> (u64, u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (
        tasks::lease::TAKEN.load(Relaxed),
        tasks::lease::MERGED_FAULT.load(Relaxed),
        tasks::lease::IN_PLACE.load(Relaxed),
    )
}

/// This CPU's current-process slot: the dock its process lives in
/// (`dock`; by default the CPU's own).
#[inline]
pub(crate) fn cur_proc() -> &'static SpinLock<Option<ProcessContext>> {
    dock::current(hal::percpu::cpu_id())
}
/// Bench-harness console capture: while on, tenant writes to the console
/// fd land in a bounded memory buffer instead of the (synchronous, ~100k
/// cycles/byte under KVM) UART, like the Linux baseline's `>/dev/null
/// 2>/tmp/err`. The harness prints the capture only for failed samples.
static CONSOLE_CAPTURE: [SpinLock<Option<Vec<u8>>>; mm::CHARGE_DOMAINS] =
    [const { SpinLock::new(None) }; mm::CHARGE_DOMAINS];
const CONSOLE_CAPTURE_MAX: usize = 64 * 1024;

fn capture_slot() -> Option<&'static SpinLock<Option<Vec<u8>>>> {
    CONSOLE_CAPTURE.get(mm::current_domain() as usize)
}

/// Drop old bytes before appending: a large write must not grow the
/// diagnostic buffer to the size of the original tenant request.
fn append_capture(buf: &mut Vec<u8>, src: &[u8]) {
    let (old, skip) = capture_plan::discard(buf.len(), src.len(), CONSOLE_CAPTURE_MAX);
    buf.drain(..old);
    if let Some(suffix) = src.get(skip..) {
        buf.extend_from_slice(suffix);
    }
}

fn console_capture(src: &[u8]) -> bool {
    // An invalid domain must not redirect tenant output to the UART.
    let Some(slot) = capture_slot() else { return true };
    let mut cap = slot.lock();
    let Some(buf) = cap.as_mut() else {
        return false;
    };
    append_capture(buf, src);
    true
}

pub fn console_capture_begin() {
    if let Some(slot) = capture_slot() {
        *slot.lock() = Some(Vec::with_capacity(CONSOLE_CAPTURE_MAX));
    }
}

pub fn console_capture_end() -> Vec<u8> {
    capture_slot().and_then(|slot| slot.lock().take()).unwrap_or_default()
}

#[test]
fn capture_retains_exact_suffix_without_growth() {
    let mut buf = Vec::with_capacity(CONSOLE_CAPTURE_MAX);
    let capacity = buf.capacity();
    let mut reference = Vec::new();
    for n in [0, 1, 65534, 1, 13, 65536, 131099, 0, 37] {
        let bytes: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        reference.extend_from_slice(&bytes);
        append_capture(&mut buf, &bytes);
        assert_eq!(buf, &reference[reference.len().saturating_sub(CONSOLE_CAPTURE_MAX)..]);
        assert_eq!(buf.capacity(), capacity);
    }
}

/// Host-wide zero-copy read-only CAS page cache: `(Arc_data_ptr, file_offset) -> PhysFrame`.
/// Shared across all tenants and isolated PML4s for `USER_RX` `.so`/`.rlib` pages.
/// Each entry pins its source `Arc` so the address key can never be reused by
/// a different file's bytes while the entry exists, and holds the frame's
/// owner reference (each mapping holds another; see `sweep_shared_ro`).
static SHARED_RO_PAGES: SpinLock<SharedRoPages> =
    SpinLock::new(alloc::collections::BTreeMap::new());
type SharedRoPages = alloc::collections::BTreeMap<(usize, usize), (mm::SharedOwner, FileRef)>;

/// Map file page `file_pos` of `data` read-only at `va` from the shared
/// cross-tenant page cache, filling the cache on a miss. Returns `Some(hit)`.
pub(crate) fn map_shared_file_page(
    data: &FileRef,
    file_pos: usize,
    va: u64,
    flags: PageFlags,
) -> Option<bool> {
    let key = (Arc::as_ptr(data) as usize, file_pos);
    let mut cache = SHARED_RO_PAGES.lock();
    let (shared, hit) = if let Some((o, _)) = cache.get(&key) {
        (o.frame(), true)
    } else {
        let frame = mm::alloc_frame_charged().ok()?;
        fill_file_frame(&frame, data, file_pos);
        // The cache takes the owner reference.
        match frame.into_shared() {
            Ok(owner) => {
                let shared = owner.frame();
                cache.insert(key, (owner, data.clone()));
                shared_ro_inserted(&mut cache);
                (shared, false)
            }
            // Reference table full: a private read-only copy.
            Err(frame) => return paging::map_4k(va, frame, flags).ok().map(|()| false),
        }
    };
    paging::map_4k_shared(va, shared, flags).ok()?;
    Some(hit)
}

/// Copy file bytes `[file_pos, file_pos + PAGE)` (clipped at EOF) into the
/// start of `frame`; the rest of the frame is left as is. Returns bytes copied.
fn copy_file_page(frame: &mm::PhysFrame, data: &FileData, file_pos: usize) -> usize {
    let mut done = 0;
    while done < PAGE_SIZE as usize {
        let src = data.chunk(file_pos + done);
        let k = src.len().min(PAGE_SIZE as usize - done);
        if k == 0 {
            break;
        }
        let _ = mm::write_frame(frame, done, &src[..k]);
        done += k;
    }
    crate::stats::add(crate::stats::Ctr::CopyBytes, done as u64);
    done
}

/// Fill a fresh (allocator-zeroed) `frame` with file page `file_pos` of
/// `data`; the part past EOF is already zero, so it is not zeroed again.
fn fill_file_frame(frame: &mm::PhysFrame, data: &FileData, file_pos: usize) {
    copy_file_page(frame, data, file_pos);
}

/// Charge a frame, reclaiming before failing as Linux does: at `memory.max`
/// (or out of RAM) drop shared read-only cache pages no file or mapping
/// still references, then retry once. Callers must not hold the cache lock.
fn alloc_frame_reclaim() -> Result<mm::PhysFrame, mm::ChargeErr> {
    mm::alloc_frame_charged().or_else(|_| {
        sweep_shared_ro();
        mm::alloc_frame_charged()
    })
}

/// [`alloc_frame_reclaim`] for callers already holding the cache lock:
/// sweeps through `cache` instead of re-locking the (non-reentrant) spinlock.
fn alloc_frame_reclaim_locked(cache: &mut SharedRoPages) -> Result<mm::PhysFrame, mm::ChargeErr> {
    mm::alloc_frame_charged().or_else(|_| {
        sweep_shared_ro_locked(cache);
        mm::alloc_frame_charged()
    })
}

/// Frames held by the cross-tenant shared read-only page cache.
pub fn shared_ro_frames() -> usize {
    SHARED_RO_PAGES.lock().len()
}

/// Drop cache entries whose file is held by nothing but the cache: no VFS
/// can open it and no VMA maps it, so the pinned file bytes are released and
/// each frame's owner reference dropped (the frame is freed once no PTE
/// still maps it). Entries are removed, not kept: once the `Arc` is freed
/// its address key may be reused by another file. Returns entries dropped.
pub fn sweep_shared_ro() -> usize {
    sweep_shared_ro_locked(&mut SHARED_RO_PAGES.lock())
}

/// Cache size that triggers the next automatic sweep on insert.
static SHARED_RO_SWEEP_AT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(SHARED_RO_SWEEP_MIN);
const SHARED_RO_SWEEP_MIN: usize = 4096;

/// After an insert: once the cache doubles past its post-sweep size, drop
/// dead entries, so a process mmapping a stream of fresh files keeps the
/// cache within 2x its live set (amortized O(1) per insert).
fn shared_ro_inserted(cache: &mut SharedRoPages) {
    use core::sync::atomic::Ordering::Relaxed;
    if cache.len() >= SHARED_RO_SWEEP_AT.load(Relaxed) {
        sweep_shared_ro_locked(cache);
        SHARED_RO_SWEEP_AT.store((cache.len() * 2).max(SHARED_RO_SWEEP_MIN), Relaxed);
    }
}

fn sweep_shared_ro_locked(cache: &mut SharedRoPages) -> usize {
    // Every cached page of a file holds its own clone of the `FileRef`.
    let mut held: alloc::collections::BTreeMap<usize, usize> = alloc::collections::BTreeMap::new();
    for &(ptr, _) in cache.keys() {
        *held.entry(ptr).or_default() += 1;
    }
    let dead: alloc::vec::Vec<(usize, usize)> = cache
        .iter()
        .filter(|((ptr, _), (_, data))| Arc::strong_count(data) <= held[ptr])
        .map(|(k, _)| *k)
        .collect();
    for k in &dead {
        if let Some((owner, _)) = cache.remove(k) {
            owner.release();
        }
    }
    dead.len()
}

/// Install the active `ProcessContext` before entering Ring 3.
pub fn set_current_process(proc: ProcessContext) {
    set_current_process_kind(crate::tenant_ledger::SessionKind::Tenant, proc);
}

/// [`set_current_process`] for an explicitly marked session kind: only
/// `KernelSelfTest` may run in the kernel charge domain.
pub fn set_current_process_kind(kind: crate::tenant_ledger::SessionKind, proc: ProcessContext) {
    crate::tenant_ledger::check_session_domain(kind);
    crate::tenant_ledger::set_cpu_session_kind(kind);
    *cur_proc().lock() = Some(proc);
}

/// Take back the active `ProcessContext` after Ring 3 exits.
pub fn take_current_process() -> Option<ProcessContext> {
    cur_proc().lock().take()
}

/// Demand-paging `#PF` handler registered with `hal::trap::set_page_fault_handler`.
/// Faults in a single 4 KiB page from the matching `Vma` on first touch.
pub fn handle_page_fault(cr2: u64, err: u64) -> bool {
    let _cost = hal::cost::scope(hal::cost::OP_FAULT);
    hal::cost::add(hal::cost::Cost::PageFault, 1);
    let billing = crate::stats::billing_slot();
    let frame = crate::stats::enter();
    let entry_root = paging::active_pml4();
    let (ok, kind) = handle_page_fault_inner(cr2, err);
    // A #PF returns (iretq) on the active root with no gate: restore the
    // entry root if the handler switched (see `ring3_root`).
    if let Some(root) = ring3_root::fix_root(entry_root, paging::active_pml4(), false) {
        paging::switch_pml4(root);
    }
    let kind = if ok || kind == crate::stats::Fault::MemcgOom {
        kind
    } else {
        crate::stats::Fault::Failed
    };
    crate::stats::fault(billing, kind, crate::stats::exit(frame));
    if !ok && (err & 1) != 0 {
        if let Some(p) = cur_proc().lock().as_ref() {
            hal::kprintln!(
                "[pf-diag] pid={} exe={} cr2={:#x} err={:#x} protection fault",
                p.pid,
                p.exe,
                cr2,
                err
            );
            let mm = p.mm();
            for v in mm.vmas.iter().filter(|v| cr2 >= v.start && cr2 < v.end) {
                hal::kprintln!(
                    "[pf-diag]   covering vma {:#x}-{:#x} flags={:#x} file={}",
                    v.start,
                    v.end,
                    v.flags.0,
                    v.file_data.is_some()
                );
            }
            for v in mm.vmas.iter().filter(|v| v.file_data.is_some()).take(96) {
                hal::kprintln!(
                    "[pf-diag]   vma {:#x}-{:#x} off={:#x} len={:#x}",
                    v.start,
                    v.end,
                    v.file_off,
                    v.file_data.as_ref().map_or(0, |d| d.len())
                );
            }
        }
    }
    ok
}

const RLIM_NLIMITS: usize = 16;
const RLIMIT_STACK: usize = 3;
const RLIMIT_NOFILE: usize = 7;
const RLIM_INFINITY: u64 = u64::MAX;

/// Linux defaults: 8 MiB soft stack, NOFILE at the FD table size, the
/// rest unlimited except the zero core size and 8 MiB memlock.
fn default_rlimits() -> [(u64, u64); RLIM_NLIMITS] {
    let mut r = [(RLIM_INFINITY, RLIM_INFINITY); RLIM_NLIMITS];
    r[RLIMIT_STACK] = (crate::elf::USER_STACK_LIMIT, RLIM_INFINITY);
    r[RLIMIT_NOFILE] = (MAX_FDS as u64, MAX_FDS as u64);
    r[4] = (0, RLIM_INFINITY); // RLIMIT_CORE
    r[8] = (8 << 20, 8 << 20); // RLIMIT_MEMLOCK
    r
}

/// Demand-zero main-thread stack below the eagerly mapped pages, down to
/// `RLIMIT_STACK` (8 MiB) like Linux's grow-down stack VMA.
static STACK_GROWTH: Vma = Vma {
    start: crate::elf::USER_STACK_TOP - crate::elf::USER_STACK_LIMIT,
    end: crate::elf::USER_STACK_TOP - crate::elf::USER_STACK_PAGES * PAGE_SIZE,
    flags: PageFlags::USER_RW,
    file_data: None,
    file_off: 0,
    file_path: None,
    shared: false,
    shm: None,
};

fn handle_page_fault_inner(cr2: u64, err: u64) -> (bool, crate::stats::Fault) {
    use crate::stats::Fault;
    if (err & 1) != 0 {
        // Present + write: a fork copy-on-write leaf (P2.4). Broken in the
        // HAL without process locks; a refused copy charge is the memcg OOM
        // (SIGKILL), never a panic.
        if (err & 2) != 0 {
            match paging::cow_fault(cr2) {
                paging::CowFault::Resolved => return (true, Fault::ForkCow),
                paging::CowFault::OverLimit => {
                    if let Some(p) = cur_proc().lock().as_ref() {
                        p.memcg_oom
                            .store(true, core::sync::atomic::Ordering::Relaxed);
                    }
                    return (false, Fault::MemcgOom);
                }
                paging::CowFault::NoMemory => {}
                paging::CowFault::NotCow => {
                    // A write-protected MAP_SHARED page (its frame is held
                    // by a freeze snapshot): object-level CoW.
                    let guard = cur_proc().lock();
                    if let Some(proc) = guard.as_ref() {
                        let shm = proc.mm().vmas.find(cr2).is_some_and(|v| v.shm.is_some());
                        if shm {
                            return resolve_fault(proc, cr2, true, true);
                        }
                    }
                }
            }
        }
        return (false, Fault::Failed);
    }
    let guard = cur_proc().lock();
    let Some(proc) = guard.as_ref() else {
        return (false, Fault::Failed);
    };
    proc.fault_sigbus
        .store(false, core::sync::atomic::Ordering::Relaxed);
    let r = resolve_fault(proc, cr2, true, err & 2 != 0);
    if r.1 == Fault::MemcgOom {
        proc.memcg_oom
            .store(true, core::sync::atomic::Ordering::Relaxed);
    }
    r
}

/// cgroup v2 `memory.events` `oom_kill` per charge domain (tenant):
/// tasks killed at that tenant's `memory.max`.
/// Per-domain memcg slot, or `None` for an invalid id (0 or
/// `>= CHARGE_DOMAINS`). Fails closed: callers reject the write (EINVAL) or
/// report zero; the HAL independently refuses to charge an invalid domain
/// (`alloc_charged_to` -> OverLimit), so a bad id never escapes its quota.
fn memcg_slot(
    a: &'static [core::sync::atomic::AtomicU64; hal::mm::CHARGE_DOMAINS],
    d: u8,
) -> Option<&'static core::sync::atomic::AtomicU64> {
    if d == 0 {
        return None;
    }
    a.get(d as usize)
}

pub(crate) static MEMCG_OOM_KILLS: [core::sync::atomic::AtomicU64; hal::mm::CHARGE_DOMAINS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; hal::mm::CHARGE_DOMAINS];

/// The calling task's tenant `oom_kill` count.
pub(crate) fn memcg_oom_kills() -> u64 {
    memcg_slot(&MEMCG_OOM_KILLS, hal::mm::current_domain())
        .map_or(0, |a| a.load(core::sync::atomic::Ordering::Relaxed))
}

pub(crate) const MEMORY_MAX_PATH: &str = "/sys/fs/cgroup/memory.max";
pub(crate) const PIDS_MAX_PATH: &str = "/sys/fs/cgroup/pids.max";
pub(crate) const CPU_WEIGHT_PATH: &str = "/sys/fs/cgroup/cpu.weight";
pub(crate) const CGROUP_PROCS_PATH: &str = "/sys/fs/cgroup/cgroup.procs";
pub(crate) const CGROUP_THREADS_PATH: &str = "/sys/fs/cgroup/cgroup.threads";

/// `/proc/cpuinfo`: one x86 stanza per online CPU (glibc `get_nprocs`
/// fallback and tools such as `nproc --all`-style scripts count them).
pub(crate) fn render_cpuinfo(n: usize) -> String {
    let mut s = String::new();
    for i in 0..n.max(1) {
        s.push_str(&alloc::format!(
            "processor\t: {i}\nvendor_id\t: rust-kernel\ncpu family\t: 6\nmodel name\t: rust-kernel vCPU\n\
             physical id\t: 0\nsiblings\t: {n}\ncore id\t\t: {i}\ncpu cores\t: {n}\napicid\t\t: {i}\n\
             flags\t\t: fpu tsc sse sse2 ssse3 sse4_1 sse4_2 popcnt avx avx2\n\n",
            n = n.max(1)
        ));
    }
    s
}

/// sysfs CPU list (`/sys/devices/system/cpu/online`): `0` or `0-N`.
pub(crate) fn render_cpu_list(n: usize) -> String {
    match n {
        0 | 1 => String::from("0\n"),
        n => alloc::format!("0-{}\n", n - 1),
    }
}

/// `(total, free)` bytes as the tenant sees them (lxcfs-style: bounded by
/// its cgroup `memory.max`). Only the tenant's own charge and the host's
/// fixed frame count: never host-wide free memory, which would show other
/// tenants' usage (Verus `procview_step::mem_view`).
pub(crate) fn tenant_mem() -> (u64, u64) {
    let (charged, limit) = memcg_stats();
    let (t, f) = crate::procview_step::mem_view(charged, limit, hal::mm::frame_stats().1);
    let pg = hal::PAGE_SIZE as u64;
    (t.saturating_mul(pg), f.saturating_mul(pg))
}

/// `/proc/meminfo` with the keys allocators and build tools parse.
pub(crate) fn render_meminfo() -> String {
    let (total, free) = tenant_mem();
    crate::procview::render_meminfo(total, free)
}

/// The tenant cgroup's `(user_usec, system_usec)` (`cpu.stat`).
pub(crate) fn cpu_stat_us() -> (u64, u64) {
    let (u, s) = crate::stats::cpu_usage_cycles();
    let us = |c: u64| crate::clock::tsc_to_ns(c) / 1000;
    let total = tasks::session_usage_ns().map_or(us(u) + us(s), |ns| ns / 1000);
    crate::stats::cpu_stat_monotone(total, us(s))
}

/// The tenant cgroup's `cpu.stat`: Ring 3 and non-idle kernel time.
/// Tasks may run on several CPUs: the per-task charge is the usage;
/// non-idle kernel time bounds its system share. The raw shares are not
/// monotone, so they go through the proved monotone step.
pub(crate) fn render_cpu_stat() -> String {
    let (user, sys) = cpu_stat_us();
    crate::stats::render_cpu_stat(user, sys)
}

/// Parse a cgroup v2 `pids.max` write: `max` or a task count.
pub(crate) fn parse_pids_max(src: &[u8]) -> Option<u64> {
    let s = core::str::from_utf8(src).ok()?;
    let s = s.strip_suffix('\n').unwrap_or(s).trim();
    if s == "max" {
        Some(u64::MAX)
    } else {
        s.parse().ok()
    }
}

/// `(pids.current, pids.max)` file text. The effective max is never above
/// the control-plane ceiling, so it is always a number.
/// Per-tenant ceiling on open kernel objects (`fs.file-max`).
pub(crate) const FILE_MAX: u64 = 16384;
pub(crate) const FILE_MAX_PATH: &str = "/proc/sys/fs/file-max";
/// `echo 1|2|3 > drop_caches`: drop clean cache pages nothing references
/// (here the shared read-only page cache's dead entries; dirty data and
/// live mappings are never touched, so it is safe for any tenant).
pub(crate) const DROP_CACHES_PATH: &str = "/proc/sys/vm/drop_caches";

/// Linux gates `drop_caches` on `CAP_SYS_ADMIN` in the initial user
/// namespace. Here the swept cache is shared by every tenant (a sweep is a
/// noisy neighbour and a timing probe of what others cached), so only the
/// host tree (task namespace 0, initial userns) with `CAP_SYS_ADMIN` may.
fn may_drop_caches(task_ns: u64, initial_userns: bool, cap_eff: u64) -> bool {
    const CAP_SYS_ADMIN: u64 = 21;
    task_ns == 0 && initial_userns && cap_eff & (1 << CAP_SYS_ADMIN) != 0
}
/// The tenant's kernel-object ledger: pipes, eventfds, AF_UNIX/AF_INET
/// sockets hold a [`crate::quota::KObj`] for their lifetime (`ENFILE`).
/// Tenant fd quota: every occupied slot of every fd table (`ENFILE`).
pub(crate) const FDS_MAX: u64 = tasks::PIDS_MAX * MAX_FDS as u64;
pub(crate) static FDS: crate::quota::ObjLedger = crate::quota::ObjLedger::new(FDS_MAX);
pub(crate) static KOBJS: crate::quota::ObjLedger = crate::quota::ObjLedger::new(FILE_MAX);

/// `/proc/sys/fs/file-nr` (allocated, free, max) and `file-max` text.
pub(crate) fn render_file_nr() -> (String, String) {
    (
        alloc::format!("{}\t0\t{}\n", KOBJS.used(), KOBJS.max()),
        alloc::format!("{}\n", KOBJS.max()),
    )
}

pub(crate) fn render_pids() -> (String, String) {
    let (cur, max) = tasks::pids_stats();
    (alloc::format!("{}\n", cur), alloc::format!("{}\n", max))
}

/// Control-plane quota per tenant (charge domain) in frames (`u64::MAX` =
/// none): the parent cgroup's `memory.max`, which the tenant can neither
/// read nor lift.
pub(crate) static MEMCG_CEILING: [core::sync::atomic::AtomicU64; hal::mm::CHARGE_DOMAINS] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; hal::mm::CHARGE_DOMAINS];

/// Each tenant cgroup's own `memory.max` (frames) as last written.
pub(crate) static MEMCG_TENANT_MAX: [core::sync::atomic::AtomicU64; hal::mm::CHARGE_DOMAINS] =
    [const { core::sync::atomic::AtomicU64::new(u64::MAX) }; hal::mm::CHARGE_DOMAINS];

/// Effective limit of tenant `d`: its own value capped by its quota. Each
/// tenant is its own HAL charge domain, so one tenant's usage never counts
/// against another's `memory.max`.
fn apply_memcg_limit(d: u8) {
    use core::sync::atomic::Ordering::Relaxed;
    if let (Some(t), Some(c)) = (
        memcg_slot(&MEMCG_TENANT_MAX, d),
        memcg_slot(&MEMCG_CEILING, d),
    ) {
        hal::mm::set_domain_limit(d, t.load(Relaxed).min(c.load(Relaxed)));
    }
}

/// The calling tenant's `(memory.current, memory.max)` in frames.
pub(crate) fn memcg_stats() -> (u64, u64) {
    hal::mm::domain_stats(hal::mm::current_domain())
}

/// The calling tenant's own `memory.max` (frames) as last written.
pub(crate) fn memcg_tenant_max() -> u64 {
    memcg_slot(&MEMCG_TENANT_MAX, hal::mm::current_domain())
        .map_or(0, |a| a.load(core::sync::atomic::Ordering::Relaxed))
}

/// Control plane, at tenant launch: set the memory quota (frames,
/// `u64::MAX` = none) of the tenant this CPU charges (its domain) and reset
/// that tenant's own `memory.max` to `max`.
pub fn set_memcg_quota(frames: u64) {
    set_memcg_quota_for(hal::mm::current_domain(), frames);
}

/// Control plane: set tenant (charge domain) `d`'s memory quota.
pub fn set_memcg_quota_for(d: u8, frames: u64) {
    use core::sync::atomic::Ordering::Relaxed;
    let (Some(c), Some(t)) = (
        memcg_slot(&MEMCG_CEILING, d),
        memcg_slot(&MEMCG_TENANT_MAX, d),
    ) else {
        return;
    };
    c.store(frames, Relaxed);
    t.store(u64::MAX, Relaxed);
    apply_memcg_limit(d);
}

/// Parse a cgroup v2 `memory.max` write: `max` or a byte count (rounded
/// down to whole pages, as Linux does), optional trailing newline. Returns
/// the limit in frames.
pub(crate) fn parse_memory_max(src: &[u8]) -> Option<u64> {
    let s = core::str::from_utf8(src).ok()?;
    let s = s.strip_suffix('\n').unwrap_or(s).trim();
    if s == "max" {
        return Some(u64::MAX);
    }
    let bytes: u64 = s.parse().ok()?;
    Some(bytes / PAGE_SIZE)
}

/// `memory.max` file text for a limit in frames.
pub(crate) fn render_memory_max(frames: u64) -> String {
    if frames == u64::MAX {
        String::from("max\n")
    } else {
        alloc::format!("{}\n", frames * PAGE_SIZE)
    }
}

/// Fault kind for a failed charged allocation.
fn memcg_fault(e: mm::ChargeErr) -> crate::stats::Fault {
    match e {
        mm::ChargeErr::OverLimit => crate::stats::Fault::MemcgOom,
        mm::ChargeErr::NoMemory => crate::stats::Fault::Failed,
    }
}

/// Usage has reached `memory.max` (the next charge would fail).
fn memcg_at_limit() -> bool {
    let (cur, max) = memcg_stats();
    cur >= max
}

/// Resolve a not-present fault at `cr2` from `proc`'s VMAs (demand zero,
/// file pages, shared CAS cache, stack growth, fork CoW). Shared by the
/// #PF hook and the syscall uaccess retry (which already holds the lock).
fn resolve_fault(
    proc: &ProcessContext,
    cr2: u64,
    diag: bool,
    write: bool,
) -> (bool, crate::stats::Fault) {
    use crate::stats::Fault;
    // Held for the whole resolve: a CLONE_VM sharer cannot unmap the VMA
    // (and drop its file data) under us. Nothing below re-takes it.
    let mut mm = proc.mm();
    let Some(vma) = mm.vmas.find(cr2).or_else(|| {
        // Grow down only within RLIMIT_STACK (capped by the reserved window).
        let lim = proc.rlimits[RLIMIT_STACK]
            .0
            .min(crate::elf::USER_STACK_LIMIT);
        let floor = crate::elf::USER_STACK_TOP - lim;
        (cr2 >= STACK_GROWTH.start.max(floor) && cr2 < STACK_GROWTH.end).then_some(&STACK_GROWTH)
    }) else {
        if !diag {
            return (false, Fault::Failed);
        }
        hal::kprintln!(
            "[pf-diag] pid={} exe={} cr2={:#x} no vma; nvmas={} mmap_next={:#x} brk={:#x}",
            proc.pid,
            proc.exe,
            cr2,
            mm.vmas.len(),
            mm.mmap_next,
            mm.brk_cur
        );
        for v in mm.vmas.iter() {
            if v.end + 0x4000_0000 > cr2 && v.start < cr2 + 0x4000_0000 {
                hal::kprintln!(
                    "[pf-diag]   vma {:#x}-{:#x} flags={:#x}",
                    v.start,
                    v.end,
                    v.flags.0
                );
            }
        }
        return (false, Fault::Failed);
    };
    let page = cr2 & !(PAGE_SIZE - 1);
    if vma.flags.0 & paging::FLAG_PRESENT == 0 {
        // PROT_NONE: never demand-map (SIGSEGV for user, EFAULT for usercopy).
        return (false, Fault::Failed);
    }
    if proc.isolated_fork_child() {
        let ok = ProcessContext::private_fork_fault(page, vma);
        if !ok && diag {
            hal::kprintln!(
                "[pf-diag] pid={} cr2={:#x} private fork fault failed vma={:#x}-{:#x} flags={:#x}",
                proc.pid,
                cr2,
                vma.start,
                vma.end,
                vma.flags.0
            );
        }
        if !ok && memcg_at_limit() {
            return (false, Fault::MemcgOom);
        }
        return (ok, Fault::ForkCow);
    }
    if let Some(ref shm) = vma.shm {
        // MAP_SHARED: every sharer maps the object's one frame. A file
        // object's page is first copied from the file (VFS lock taken and
        // dropped before the object's); a page wholly past EOF is SIGBUS
        // (BUS_ADRERR) for a user access, EFAULT for usercopy.
        let index = (vma.file_off + (page - vma.start)) / PAGE_SIZE;
        let data = if shm.file.is_some() {
            match shm.file_data() {
                Some(d) if (index as usize) < d.len().div_ceil(PAGE_SIZE as usize) => Some(d),
                _ => {
                    proc.fault_sigbus
                        .store(true, core::sync::atomic::Ordering::Relaxed);
                    return (false, Fault::Failed);
                }
            }
        } else {
            None
        };
        let fill = data.as_ref().map(|d| {
            move |f: &mm::PhysFrame| {
                copy_file_page(f, d, (index * PAGE_SIZE) as usize);
            }
        });
        let fill_ref = fill.as_ref().map(|f| f as &dyn Fn(&mm::PhysFrame));
        let (shm, flags) = (shm.clone(), vma.flags);
        let writable = flags.0 & hal::paging::FLAG_WRITABLE != 0;
        if shm.would_copy(index, writable, write) {
            // Two-phase (K-b3): unshare every mapper's page tables over the
            // page before the copy, so a frame shortage fails the fault
            // with the object unchanged (coherent), not after the copy.
            drop(mm);
            if !tasks::shm_prepare_zap(proc, &shm, index, index + 1) {
                return (false, Fault::Failed);
            }
            mm = proc.mm();
        }
        let mut r = shm.fault(index, page, flags, fill_ref, write);
        if let Ok(shm_anon::Faulted::Copied) = r {
            // This object now has a private copy: every mapping of the
            // held frame by this object goes, then the write maps the copy.
            // `shm_zap` walks every mapper's VMAs, this one's included: the
            // non-reentrant mm guard must be released first (it deadlocked).
            drop(mm);
            if !tasks::shm_zap(proc, &shm, index, index + 1) {
                // Out of memory unsharing a mapper's page table: that
                // mapper still maps the old frame (its PTE keeps the ref,
                // so nothing is freed under it). Fail rather than map a
                // copy it would not see.
                return (false, Fault::Failed);
            }
            // Re-take it for the refault: another mapper's concurrent zap
            // must not run between picking the frame and mapping it (that
            // left a stale frame mapped and its shared ref leaked).
            let _mm = proc.mm();
            r = shm.fault(index, page, flags, fill_ref, write);
        }
        return match r {
            Ok(_) if data.is_some() => (true, Fault::FilePrivate),
            Ok(_) => (true, Fault::Anon),
            Err(shm_anon::ShmErr::Charge(e)) => (false, memcg_fault(e)),
            Err(shm_anon::ShmErr::Full) => (false, Fault::Failed),
        };
    }
    // M37: Zero-copy shared CAS page cache for read-only/executable file-backed
    // pages, with Linux-style fault-around: the aligned 16-page window around
    // the fault is mapped from the cache in one go (file data is resident).
    if vma.flags.0 == PageFlags::USER_RX.0 || vma.flags.0 == PageFlags::USER_RO.0 {
        if let Some(ref data) = vma.file_data {
            // Fault-around maps only neighbours already resident in the shared
            // cache: no allocation or copy for pages that may never be used
            // (an earlier allocate-on-around variant mapped 118k unused pages
            // per cargo build and was slower).
            const FAULT_AROUND: u64 = 16 * PAGE_SIZE;
            let lo = (page & !(FAULT_AROUND - 1)).max(vma.start);
            let hi = ((page & !(FAULT_AROUND - 1)) + FAULT_AROUND).min(vma.end);
            let mut cache = SHARED_RO_PAGES.lock();
            let mut kind = Fault::SharedHit;
            let mut p = lo;
            // VMAs are disjoint (a MAP_FIXED overlay such as an ld.so
            // segment over a whole-file mapping split it), so every page
            // of [lo, hi) is this VMA's: no overlay can shadow one.
            // One leaf-table walk for the window's occupancy and one ordered
            // range scan of the cache for its resident neighbours (instead of
            // a page walk + BTreeMap lookup per page under the global lock).
            let npages = (hi - lo) / PAGE_SIZE;
            let occupied = paging::occupied_mask(lo, npages);
            let ptr = Arc::as_ptr(data) as usize;
            let pos_lo = (vma.file_off + (lo - vma.start)) as usize;
            let pos_hi = pos_lo + (hi - lo) as usize;
            let mut resident = [None; 16];
            let mut swept = false;
            for (&(_, pos), (o, _)) in cache.range((ptr, pos_lo)..(ptr, pos_hi)) {
                let off = pos - pos_lo;
                if off % PAGE_SIZE as usize == 0 {
                    resident[off / PAGE_SIZE as usize] = Some(o.frame());
                }
            }
            while p < hi {
                let i = ((p - lo) / PAGE_SIZE) as usize;
                if p != page && occupied >> i & 1 != 0 {
                    p += PAGE_SIZE;
                    continue;
                }
                let file_pos = pos_lo + i * PAGE_SIZE as usize;
                let key = (ptr, file_pos);
                // A miss insert may sweep the cache: after it, re-look up.
                let hit = if swept {
                    cache.get(&key).map(|(o, _)| o.frame())
                } else {
                    resident[i]
                };
                let shared = if let Some(f) = hit {
                    f
                } else if p != page {
                    p += PAGE_SIZE;
                    continue;
                } else {
                    // The cache lock is held: reclaim through the guard
                    // (re-locking it here self-deadlocked at memory.max).
                    let frame = match alloc_frame_reclaim_locked(&mut cache) {
                        Ok(f) => f,
                        Err(e) => return (false, memcg_fault(e)),
                    };
                    fill_file_frame(&frame, data, file_pos);
                    kind = Fault::SharedMiss;
                    // The cache takes the owner reference.
                    match frame.into_shared() {
                        Ok(owner) => {
                            let shared = owner.frame();
                            cache.insert(key, (owner, data.clone()));
                            shared_ro_inserted(&mut cache);
                            swept = true;
                            shared
                        }
                        // Reference table full: a private read-only copy.
                        Err(frame) => {
                            let ok = paging::map_4k(p, frame, vma.flags).is_ok();
                            return (ok, if ok { kind } else { Fault::Failed });
                        }
                    }
                };
                let ok = paging::map_4k_shared(p, shared, vma.flags).is_ok();
                if p == page && !ok {
                    return (false, Fault::Failed);
                }
                if p != page {
                    crate::stats::add(crate::stats::Ctr::FaultAroundPages, 1);
                }
                p += PAGE_SIZE;
            }
            return (true, kind);
        }
    }
    let frame = match alloc_frame_reclaim() {
        Ok(f) => f,
        Err(e) => return (false, memcg_fault(e)),
    };
    crate::stats::add(crate::stats::Ctr::ZeroBytes, PAGE_SIZE);
    if let Some(ref data) = vma.file_data {
        let file_pos = (vma.file_off + (page - vma.start)) as usize;
        copy_file_page(&frame, data, file_pos);
    }
    let kind = if vma.file_data.is_some() {
        Fault::FilePrivate
    } else {
        Fault::Anon
    };
    // map_4k consumes the frame and frees it on error.
    (paging::map_4k(page, frame, vma.flags).is_ok(), kind)
}

pub(crate) use hal::ring3_root;

/// Global syscall entry point passed to `hal::syscall::enter_user_mode`.
pub fn handle_syscall(args: SyscallArgs) -> SyscallAction {
    // Per-op HAL cost attribution (K-p1..K-p5 contracts, perf-op-contract.py).
    let _cost = hal::cost::scope(if args.nr < hal::cost::NSYS as u64 {
        args.nr as u16
    } else {
        hal::cost::OP_OTHER
    });
    let billing = crate::stats::billing_slot();
    let frame = crate::stats::enter();
    // Ring 3 was entered on this root behind `ring3_gate`; a plain return
    // must resume on it whatever raw CR3 switches the handler made.
    let entry_root = paging::active_pml4();
    let nr = args.nr;
    crate::stats::syscall_begin();
    // THREAD-SMP lease: rewound for the owner before any side effect.
    if let Some(a) = tasks::lease::syscall_entry(nr) {
        crate::stats::syscall(billing, nr, crate::stats::exit(frame));
        return a;
    }
    // K-b1 audit (no-op unless built with `uaccess-ledger`).
    hal::uaccess::ledger::begin();
    tasks::note_syscall_entry();
    if let Some(p) = cur_proc().lock().as_mut() {
        raise_alarm(p);
    }
    let mut action = handle_syscall_inner(args);
    if let SyscallAction::Return(ret) = action {
        maybe_deliver_signal(ret, &mut action);
    }
    if let SyscallAction::Exit(status) = action {
        // Non-root processes exit into the next task; the root ends the session.
        action = tasks::exit_process(status);
    }
    let gated = matches!(
        action,
        SyscallAction::SwitchTask { .. } | SyscallAction::Exit(_)
    );
    if let Some(root) = ring3_root::fix_root(entry_root, paging::active_pml4(), gated) {
        paging::switch_pml4(root);
    }
    hal::uaccess::ledger::end(nr);
    // K-e: no lock held here; this CPU pays the IPI debt it ran up during
    // the syscall (sends never wait, see `hal::ipi_quota`).
    hal::ipi_quota::pay_debt();
    tasks::flush_pipe_wakes();
    crate::stats::syscall(billing, nr, crate::stats::exit(frame));
    action
}

/// Linux `copy_process` flag checks (EINVAL): CLONE_NEWNS/CLONE_NEWUSER with
/// CLONE_FS, CLONE_THREAD without CLONE_SIGHAND, CLONE_NEWUSER with
/// CLONE_THREAD, CLONE_SIGHAND without CLONE_VM.
fn clone_flags_valid(flags: u64) -> Result<(), i64> {
    const CLONE_VM: u64 = 0x100;
    const CLONE_FS: u64 = 0x200;
    const CLONE_SIGHAND: u64 = 0x800;
    const CLONE_THREAD: u64 = 0x1_0000;
    const CLONE_NEWNS: u64 = 0x2_0000;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    let bad = (flags & (CLONE_NEWNS | CLONE_FS) == CLONE_NEWNS | CLONE_FS)
        || (flags & (CLONE_NEWUSER | CLONE_FS) == CLONE_NEWUSER | CLONE_FS)
        || (flags & CLONE_THREAD != 0 && flags & CLONE_SIGHAND == 0)
        || (flags & (CLONE_NEWUSER | CLONE_THREAD) == CLONE_NEWUSER | CLONE_THREAD)
        || (flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0);
    if bad { Err(-EINVAL) } else { Ok(()) }
}

/// Linux argument checks taken before any routing, so every path (self,
/// sibling thread, other process) answers the same errno:
/// - `tgkill`: tgid or tid <= 0, or sig > 64: EINVAL; `tkill`: tid <= 0.
/// - `futex` WAIT/WAKE_BITSET with an empty bitset (val3 == 0): EINVAL.
/// - `futex` REQUEUE/CMP_REQUEUE with a misaligned second word: EINVAL.
fn early_errno(args: &SyscallArgs) -> Option<i64> {
    match args.nr {
        SYS_TGKILL if args.a1 as i32 <= 0 || args.a2 as i32 <= 0 || args.a3 > 64 => Some(-EINVAL),
        SYS_TKILL if args.a1 as i32 <= 0 || args.a2 > 64 => Some(-EINVAL),
        SYS_FUTEX if matches!(args.a2 & 0x7f, 9 | 10) && args.a6 as u32 == 0 => Some(-EINVAL),
        SYS_FUTEX if matches!(args.a2 & 0x7f, 3 | 4) && (args.a1 | args.a5) & 3 != 0 => {
            Some(-EINVAL)
        }
        _ => None,
    }
}

fn handle_syscall_inner(mut args: SyscallArgs) -> SyscallAction {
    const CLONE_VFORK_VM_SIGCHLD: u64 = 0x4000 | 0x100 | 17;
    if crate::syscall_policy::is_denied(args.nr) {
        return SyscallAction::Return(-ENOSYS);
    }
    if matches!(args.nr, SYS_ALARM | SYS_GETITIMER | SYS_SETITIMER) {
        return SyscallAction::Return(sys_itimer(&args));
    }
    if !tasks::is_wait_nr(args.nr)
        || (args.nr == SYS_FUTEX && args.a2 & 0x7f != 0 && args.a2 & 0x7f != 9)
    {
        tasks::PROGRESS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    if let Some(e) = early_errno(&args) {
        return SyscallAction::Return(e);
    }
    if args.nr == SYS_CLONE {
        if let Err(e) = clone_flags_valid(args.a1) {
            return SyscallAction::Return(e);
        }
    }
    // glibc fork uses SIGCHLD | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID.
    if args.nr == SYS_FORK || (args.nr == SYS_CLONE && args.a1 == 0x0120_0011 && args.a2 == 0) {
        return tasks::fork_process(if args.nr == SYS_CLONE {
            Some(args.a4)
        } else {
            None
        });
    }
    // bwrap: raw clone(CLONE_NEWNS|CLONE_NEWUSER|SIGCHLD, NULL). A fork whose
    // child alone enters fresh namespaces; the parent keeps its own.
    const CLONE_NS_FORK: u64 = 0x0002_0000 | 0x1000_0000;
    const FORK_OK: u64 = CLONE_NS_FORK | 0x0120_0000 | 0x0010_0000 | 0xff;
    if args.nr == SYS_CLONE
        && args.a2 == 0
        && args.a1 & CLONE_NS_FORK != 0
        && args.a1 & !FORK_OK == 0
        && args.a1 & 0xff == 17
    {
        let saved = {
            let mut g = cur_proc().lock();
            let Some(p) = g.as_mut() else {
                return SyscallAction::Return(-ENOSYS);
            };
            let saved = p.vfs.share();
            let r = p.sys_unshare(args.a1 & CLONE_NS_FORK);
            if r != 0 {
                p.vfs = saved;
                return SyscallAction::Return(r);
            }
            saved
        };
        let tid = if args.a1 & 0x0120_0000 != 0 {
            Some(args.a4)
        } else {
            None
        };
        let action = tasks::fork_process(tid);
        if let Some(p) = cur_proc().lock().as_mut() {
            p.vfs = saved;
        }
        return action;
    }
    // clone(CLONE_VM | sig) without CLONE_VFORK: a process running
    // concurrently in the caller's address space (shared mm). CLONE_FS and
    // CLONE_FILES are accepted as before (342bf06; fs/fd state is copied).
    const CLONE_VM: u64 = 0x100;
    const CLONE_VFORK: u64 = 0x4000;
    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    const VM_OK: u64 = 0xff | CLONE_VM | 0x200 | 0x400;
    if args.nr == SYS_CLONE
        && args.a1 & CLONE_VM != 0
        && args.a1 & CLONE_VFORK == 0
        && args.a1 & !(VM_OK | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_SETTID) == 0
    {
        let opt = |bit: u64, v: u64| (args.a1 & bit != 0).then_some(v);
        return tasks::clone_vm_process(
            args.a2,
            opt(CLONE_PARENT_SETTID, args.a3),
            opt(CLONE_CHILD_SETTID, args.a4),
            opt(CLONE_SETTLS, args.a5),
        );
    }
    if args.nr == SYS_VFORK
        || (args.nr == SYS_CLONE && args.a1 == CLONE_VFORK_VM_SIGCHLD)
        || (args.nr == SYS_CLONE
            && args.a1 & (CLONE_VM | CLONE_VFORK) == CLONE_VM | CLONE_VFORK
            && args.a1 & !(VM_OK | CLONE_VFORK) == 0)
    {
        return tasks::vfork_process(if args.nr == SYS_CLONE { args.a2 } else { 0 });
    }
    if args.nr == SYS_IOCTL && (RK_SNAP_FREEZE..=RK_SNAP_THAW_WORKER).contains(&args.a2) {
        if let Some(action) = snapshot_ioctl(&args) {
            return action;
        }
    }
    if let Some(action) = blocking_preamble(&args) {
        return action;
    }
    if args.nr == SYS_RT_SIGRETURN {
        return sys_rt_sigreturn();
    }
    if args.nr == SYS_KILL {
        // Linux pid_t is signed 32-bit. libc may zero-extend a negative PGID.
        let pid = args.a1 as i32 as i64;
        args.a1 = pid as u64;
        if pid < -1 {
            if args.a2 > 64 {
                return SyscallAction::Return(-EINVAL);
            }
            let (r, myself) =
                tasks::signal_group(-pid, args.a2).unwrap_or((-crate::proc::ESRCH, false));
            if !myself {
                return SyscallAction::Return(r);
            }
            args.a1 = 0;
        }
    }
    if matches!(args.nr, SYS_KILL | SYS_TGKILL | SYS_TKILL) {
        if let Some(status) = self_kill_terminates(&args) {
            return exit_current(status);
        }
    }
    if args.nr == SYS_KILL && (args.a1 as i64) > 0 {
        let (me, vme) = cur_proc()
            .lock()
            .as_ref()
            .map_or((0, 0), |p| (p.pid, p.vpid));
        if args.a1 as i64 != me && args.a1 as i64 != vme && (0..=64).contains(&args.a2) {
            if let Some(r) = tasks::kill_other(args.a1 as i64, args.a2) {
                return SyscallAction::Return(r);
            }
        }
    }
    if args.nr == SYS_RT_SIGQUEUEINFO && (args.a1 as i64 as i32) > 0 && (1..=64).contains(&args.a2)
    {
        // Another process: permission-check the forged si_code, then kill.
        let target = args.a1 as i64 as i32 as i64;
        let other = cur_proc().lock().as_ref().map(|p| {
            let mut code = [0u8; 4];
            let ok = p.copy_in(args.a3.wrapping_add(8), &mut code).is_ok();
            (
                target != p.pid && target != p.vpid,
                ok,
                i32::from_le_bytes(code),
            )
        });
        if let Some((true, ok, code)) = other {
            let r = if !ok {
                -EFAULT
            } else if code >= 0 || code == -6 {
                -1 // EPERM
            } else {
                tasks::kill_other(target, args.a2).unwrap_or(-crate::proc::ESRCH)
            };
            return SyscallAction::Return(r);
        }
    }
    if args.nr == SYS_EXECVE {
        return handle_reentrant_execve(args.a1, args.a2, args.a3);
    }
    const CLONE_THREAD: u64 = 0x10000;
    if args.nr == SYS_CLONE && (args.a1 & CLONE_THREAD) != 0 && args.a2 != 0 {
        return queue_clone_thread(args.a1, args.a2, args.a3, args.a4, args.a5);
    }
    if (args.nr == SYS_FUTEX && ((args.a2 & 0x7f) == 0 || (args.a2 & 0x7f) == 9))
        || args.nr == SYS_SCHED_YIELD
        || args.nr == SYS_READ
        || args.nr == SYS_RECVFROM
        || args.nr == SYS_RECVMSG
        || args.nr == SYS_SPLICE
        || (args.nr == SYS_WRITE && inet_sys::is_blocking_write_fd(args.a1))
        || matches!(
            args.nr,
            SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDTO | SYS_SENDMSG
        )
    {
        let mut guard = cur_proc().lock();
        let mut proc_level = None;
        let mut read_keys: Option<Vec<crate::runq::WaitOn>> = None;
        if let Some(proc) = guard.as_mut() {
            const MSG_DONTWAIT: u64 = 0x40;
            let is_read = args.nr == SYS_READ
                || args.nr == SYS_RECVFROM
                || args.nr == SYS_RECVMSG
                || args.nr == SYS_SPLICE
                || args.nr == SYS_WRITE
                || matches!(
                    args.nr,
                    SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT | SYS_SENDTO | SYS_SENDMSG
                );
            // recvmsg has (fd, msg, flags); splice (fd, off, fd, off, len,
            // flags); read/recvfrom have (fd, buf, len, flags).
            let (len_nonzero, rflags) = match args.nr {
                SYS_RECVMSG | SYS_SENDMSG => (true, args.a3),
                SYS_ACCEPT | SYS_ACCEPT4 | SYS_CONNECT => (true, 0),
                SYS_WRITE => (args.a3 != 0, 0),
                SYS_SPLICE => (
                    args.a5 != 0,
                    if args.a6 & 2 != 0 { MSG_DONTWAIT } else { 0 },
                ),
                _ => (args.a3 != 0, args.a4),
            };
            let retry_read = is_read
                && len_nonzero
                && (args.nr == SYS_READ || rflags & MSG_DONTWAIT == 0)
                && match proc.fds.get(args.a1 as usize) {
                    Some(Some(FdEntry::PipeRead(pipe)))
                        if args.nr == SYS_READ || args.nr == SYS_SPLICE =>
                    {
                        let p = pipe.lock();
                        p.data.is_empty() && p.writers != 0 && !p.read_nonblocking
                    }
                    // std's spawn reports exec errors over a SEQPACKET socketpair.
                    Some(Some(FdEntry::Local(sock)))
                        if matches!(args.nr, SYS_READ | SYS_RECVFROM | SYS_RECVMSG) =>
                    {
                        sock.inbox.lock().is_empty()
                            && !sock.eof()
                            && !sock.nonblocking.load(core::sync::atomic::Ordering::Relaxed)
                    }
                    // AF_INET: try first, wait only on EAGAIN (below).
                    Some(Some(FdEntry::Socket(f))) if args.nr != SYS_SPLICE => inet_sys::blocks(f),
                    Some(Some(FdEntry::SignalFd(sf))) if args.nr == SYS_READ => {
                        let sf = sf.lock();
                        !sf.nonblocking && proc.pending_signals() & sf.mask == 0
                    }
                    // A named AF_UNIX listener waits for a connection.
                    Some(Some(FdEntry::Local(sock)))
                        if matches!(args.nr, SYS_ACCEPT | SYS_ACCEPT4) =>
                    {
                        !sock.nonblocking.load(core::sync::atomic::Ordering::Relaxed)
                            && sock
                                .unix
                                .as_ref()
                                .and_then(|m| m.listening())
                                .is_some_and(|l| !l.has_pending())
                    }
                    // A full pipe: try first, wait only on EAGAIN (below).
                    Some(Some(FdEntry::PipeWrite(p))) if args.nr == SYS_WRITE => {
                        !p.lock().write_nonblocking
                    }
                    _ => false,
                };
            let inet = matches!(
                proc.fds.get(args.a1 as usize),
                Some(Some(FdEntry::Socket(_)))
            );
            if is_read && !retry_read {
                tasks::PROGRESS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                return proc.dispatch(args);
            }
            // recvmsg/splice validate their arguments (ESPIPE, EINVAL, EBADF,
            // ...) before waiting, so try once and only block on EAGAIN.
            if retry_read && (inet || matches!(args.nr, SYS_RECVMSG | SYS_SPLICE | SYS_WRITE)) {
                match proc.dispatch(args) {
                    // An EAGAIN attempt consumed nothing (no byte queued, no
                    // state changed), so the retry after the wait is a fresh
                    // fetch, as if the syscall were restarted (K-b1 ledger).
                    SyscallAction::Return(r) if r == -EAGAIN => hal::uaccess::ledger::begin(),
                    other => {
                        tasks::PROGRESS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                        return other;
                    }
                }
            }
            // A caught signal ends a blocking pipe read or futex wait (or
            // restarts it after the handler under SA_RESTART).
            if (retry_read || args.nr == SYS_FUTEX) && proc.ready_signals() != 0 {
                if args.nr == SYS_FUTEX && tasks::cancel_shared_wait(proc.pid, proc.active_tid) {
                    // A remote wake counted us: report it; the signal is
                    // delivered on return without losing that wake.
                    proc.task.wait_deadline = None;
                    return SyscallAction::Return(0);
                }
                // A blocking send that already queued bytes returns that count.
                if let Some(Some(FdEntry::Socket(f))) = proc.fds.get(args.a1 as usize) {
                    let n = inet_sys::take_partial_send(f);
                    if n > 0 {
                        return SyscallAction::Return(n as i64);
                    }
                }
                drop(guard);
                let timed = args.nr == SYS_FUTEX && args.a4 != 0;
                return signal_interrupt(&args, timed)
                    .unwrap_or(SyscallAction::Return(-crate::timedwait::EINTR));
            }
            // FUTEX_WAIT: park this thread on the futex (with its deadline)
            // when a sibling can run, else sleep the process until timeout.
            if args.nr == SYS_FUTEX {
                match tasks::futex_wait(proc, &args) {
                    tasks::FutexWait::Act(a) => return a,
                    tasks::FutexWait::Block(d) => {
                        drop(guard);
                        if let Some(a) = signal_interrupt(&args, true) {
                            return a;
                        }
                        return tasks::block_and_retry(args.nr, &[tasks::IO], Some(d));
                    }
                    tasks::FutexWait::Legacy => {}
                    tasks::FutexWait::BlockUntimed => {
                        drop(guard);
                        if let Some(a) = signal_interrupt(&args, false) {
                            return a;
                        }
                        return tasks::block_and_retry(args.nr, &[tasks::IO], None);
                    }
                }
            }
            #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
            if retry_read {
                static R: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                if R.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % (1 << 20) < 4 {
                    hal::kprintln!(
                        "[jcode-retry] nr={} a1={:#x} tid={} runnable={}",
                        args.nr,
                        args.a1,
                        proc.active_tid,
                        proc.runnable.len()
                    );
                }
            }
            // Every thread is only waiting: block the process instead of
            // rotating until the next timer tick.
            if (retry_read || args.nr == SYS_FUTEX)
                && !proc.runnable.is_empty()
                && tasks::idle_rotation(proc)
            {
                drop(guard);
                return tasks::block_process_and_retry(args.nr, &[tasks::IO]);
            }
            if let Some(next) = proc.runnable.pop_front() {
                let mut cur_regs = hal::syscall::current_user_regs();
                cur_regs.rax = 0;
                if retry_read {
                    cur_regs.rcx -= 2;
                    cur_regs.rax = args.nr;
                }
                proc.runnable.push_back(SavedThread {
                    owner_turn: false,
                    tid: proc.active_tid,
                    sig_blocked: proc.sig_blocked,
                    sig_pending: core::mem::take(&mut proc.thread_pending),
                    wait_deadline: proc.task.wait_deadline.take(),
                    regs: cur_regs,
                    child_tidptr: proc.active_clear_tid,
                    flags: if proc.active_clear_tid != 0 {
                        0x0020_0000
                    } else {
                        0
                    },
                });
                proc.active_tid = next.tid;
                proc.sig_blocked = next.sig_blocked;
                proc.thread_pending = next.sig_pending;
                proc.task.wait_deadline = next.wait_deadline;
                proc.active_clear_tid = if (next.flags & 0x0020_0000) != 0 {
                    next.child_tidptr
                } else {
                    0
                };
                return SyscallAction::SwitchThread(next.regs);
            }
            proc_level = Some(retry_read);
            // A lone blocking pipe/socketpair read or pipe write waits on
            // that fd's keys rather than the global IO key.
            if retry_read && proc.futex_parked.is_empty() {
                let mut k = Vec::new();
                if proc.fd_wait_keys(args.a1 as i32, &mut k).is_some() {
                    read_keys = Some(k);
                }
            }
        }
        drop(guard);
        match proc_level {
            Some(true) => {
                #[cfg(all(feature = "jcode-workload", feature = "syscall-trace"))]
                {
                    static B: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
                    if B.fetch_add(1, core::sync::atomic::Ordering::Relaxed) % (1 << 20) < 4 {
                        hal::kprintln!(
                            "[jcode-block] nr={} a1={:#x} a2={:#x} a3={:#x}",
                            args.nr,
                            args.a1,
                            args.a2,
                            args.a3
                        );
                    }
                }
                return match &read_keys {
                    Some(k) => tasks::block_and_retry(args.nr, k, None),
                    None => tasks::block_and_retry(args.nr, &[tasks::IO], None),
                };
            }
            Some(false) if args.nr == SYS_SCHED_YIELD => return tasks::yield_process(),
            _ => {}
        }
    }
    if args.nr == SYS_EXIT {
        let mut guard = cur_proc().lock();
        if let Some(proc) = guard.as_mut() {
            if proc.active_clear_tid != 0 {
                let _ = proc.copy_out(proc.active_clear_tid, &0i32.to_le_bytes());
                let tid_addr = proc.active_clear_tid;
                proc.wake_parked(tid_addr, usize::MAX);
            }
            if proc.runnable.is_empty() {
                tasks::recall_leases(proc);
            }
            if let Some(next) = proc.runnable.pop_front() {
                // The exiting thread is gone: drop its table entry and its
                // pids charge (the table no longer grows per spawned thread).
                let dead = proc.active_tid;
                tasks::thread_exited(proc.threads.threads.remove(&dead).is_some());
                proc.active_tid = next.tid;
                proc.sig_blocked = next.sig_blocked;
                proc.thread_pending = next.sig_pending;
                proc.task.wait_deadline = next.wait_deadline;
                proc.active_clear_tid = if (next.flags & 0x0020_0000) != 0 {
                    next.child_tidptr
                } else {
                    0
                };
                return SyscallAction::SwitchThread(next.regs);
            }
        }
    }
    let mut guard = cur_proc().lock();
    let action = match guard.as_mut() {
        Some(proc) => proc.dispatch(args),
        None => SyscallAction::Return(-ENOSYS),
    };
    drop(guard);
    blocking_epilogue(&args, action)
}

/// `copy_from_user` with demand-fault retry against the current process, for
/// call sites that do not hold `CURRENT_PROC` (must not be called under it).
fn copy_in_current(addr: u64, dst: &mut [u8]) -> Result<(), i64> {
    uaccess::copy_from_user(addr, dst).or_else(|_| match cur_proc().lock().as_ref() {
        Some(p) => p.copy_in(addr, dst),
        None => Err(-EFAULT),
    })
}

/// `copy_to_user` counterpart of [`copy_in_current`].
fn copy_out_current(addr: u64, src: &[u8]) -> Result<(), i64> {
    uaccess::copy_to_user(addr, src).or_else(|_| match cur_proc().lock().as_ref() {
        Some(p) => p.copy_out(addr, src),
        None => Err(-EFAULT),
    })
}

fn timespec_ns(ptr: u64) -> Result<u64, i64> {
    let mut ts = [0u8; 16];
    copy_in_current(ptr, &mut ts)?;
    let sec = decode::i64_at(&ts, 0);
    let nsec = decode::i64_at(&ts, 8);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-EINVAL);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64))
}

/// Linux `wait4`/`kernel_waitid` argument checks, done before any child
/// lookup so a bad call is EINVAL even with no children (not ECHILD).
fn wait_args_invalid(args: &SyscallArgs) -> bool {
    const WNOHANG: u64 = 1;
    const WSTOPPED: u64 = 2;
    const WEXITED: u64 = 4;
    const WCONTINUED: u64 = 8;
    const WNOWAIT: u64 = 0x0100_0000;
    const W_ALL_CLONE_NOTHREAD: u64 = 0x2000_0000 | 0x4000_0000 | 0x8000_0000;
    if args.nr == SYS_WAIT4 {
        return args.a3 & !(WNOHANG | WSTOPPED | WCONTINUED | W_ALL_CLONE_NOTHREAD) != 0;
    }
    let opts = args.a4;
    let id = args.a2 as i64 as i32;
    opts & !(WNOHANG | WSTOPPED | WEXITED | WCONTINUED | WNOWAIT | W_ALL_CLONE_NOTHREAD) != 0
        || opts & (WEXITED | WSTOPPED | WCONTINUED) == 0
        || match args.a1 {
            0 | 3 => false,
            1 => id <= 0,
            2 => id < 0,
            _ => true,
        }
}

/// Waits that must block before the handler runs: `wait4`/`waitid` on a
/// live child and relative `nanosleep`/`clock_nanosleep`.
fn blocking_preamble(args: &SyscallArgs) -> Option<SyscallAction> {
    const WNOHANG: u64 = 1;
    match args.nr {
        SYS_WAIT4 | SYS_WAITID if wait_args_invalid(args) => Some(SyscallAction::Return(-EINVAL)),
        SYS_WAIT4 => {
            let pid = args.a1 as i64 as i32 as i64;
            tasks::prepare_wait(args, if pid > 0 { pid } else { -1 }, args.a3 & WNOHANG != 0)
        }
        SYS_WAITID => {
            let want = if args.a1 == 1 { args.a2 as i64 } else { -1 };
            tasks::prepare_wait(args, want, args.a4 & WNOHANG != 0)
        }
        SYS_RT_SIGSUSPEND => {
            // Linux: swap in the temporary mask, sleep until a handled or
            // fatal signal arrives, return -EINTR; the handler runs under the
            // temporary mask and sigreturn restores the caller's.
            if args.a2 != 8 {
                return Some(SyscallAction::Return(-EINVAL));
            }
            let mut m = [0u8; 8];
            if let Err(e) = copy_in_current(args.a1, &mut m) {
                return Some(SyscallAction::Return(e));
            }
            {
                let mut g = cur_proc().lock();
                let p = g.as_mut()?;
                if p.sigsuspend_saved.is_none() {
                    p.sigsuspend_saved = Some(p.sig_blocked);
                }
                p.sig_blocked = u64::from_le_bytes(m) & !signal::UNBLOCKABLE;
            }
            Some(signal_interrupt(args, false).unwrap_or_else(|| {
                tasks::block_and_retry(args.nr, &[crate::runq::WaitOn::Sleep], None)
            }))
        }
        SYS_PAUSE => {
            // Linux: sleep until a handled or fatal signal, then -EINTR.
            Some(signal_interrupt(args, false).unwrap_or_else(|| {
                tasks::block_and_retry(args.nr, &[crate::runq::WaitOn::Sleep], None)
            }))
        }
        SYS_NANOSLEEP | SYS_CLOCK_NANOSLEEP => {
            let (flags, ptr) = if args.nr == SYS_NANOSLEEP {
                (0, args.a1)
            } else {
                (args.a2, args.a3)
            };
            // CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME share one clock.
            // Linux: valid clocks without an nsleep op (THREAD_CPUTIME,
            // MONOTONIC_RAW, *_COARSE) fail EOPNOTSUPP; unknown ids EINVAL.
            if args.nr == SYS_CLOCK_NANOSLEEP && !matches!(args.a1, 0 | 1 | 7) {
                let e = if matches!(args.a1, 3..=6) {
                    EOPNOTSUPP
                } else {
                    EINVAL
                };
                return Some(SyscallAction::Return(-e));
            }
            let ns = match timespec_ns(ptr) {
                Ok(ns) => ns,
                Err(e) => return Some(SyscallAction::Return(e)),
            };
            // Absolute CLOCK_REALTIME deadlines map onto the monotonic timeline.
            let ns = if args.nr == SYS_CLOCK_NANOSLEEP
                && args.a1 == crate::clock::CLOCK_REALTIME
                && flags & crate::timedwait::TIMER_ABSTIME != 0
            {
                ns.saturating_sub(crate::clock::realtime_offset_ns())
            } else if flags & crate::timedwait::TIMER_ABSTIME != 0
                && args.nr == SYS_CLOCK_NANOSLEEP
                && args.a1 == crate::clock::CLOCK_MONOTONIC
            {
                // The caller's MONOTONIC lags the shared timeline by mono_lag.
                ns.wrapping_add(tasks::current_mono_lag())
            } else if flags & crate::timedwait::TIMER_ABSTIME != 0
                && args.nr == SYS_CLOCK_NANOSLEEP
                && args.a1 == crate::clock::CLOCK_BOOTTIME
            {
                // An imported clone's BOOTTIME leads the host by guest_boot - host.
                let lag = tasks::current_boot_lag();
                let now = mono_ns();
                ns.wrapping_sub(crate::clock_resync::guest_boot(now, lag).wrapping_sub(now))
            } else {
                ns
            };
            if flags & crate::timedwait::TIMER_ABSTIME != 0 {
                let t = tasks::user_to_sched(crate::timedwait::sleep_deadline(flags, 0, ns));
                let d = t.deadline().unwrap_or(0);
                if t.expired(tasks::now_ns()) {
                    return Some(SyscallAction::Return(0));
                }
                if let Some(a) = signal_interrupt(args, true) {
                    return Some(a);
                }
                return Some(tasks::block_and_retry(
                    args.nr,
                    &[crate::runq::WaitOn::Sleep],
                    Some(d),
                ));
            }
            let d = tasks::with_session(|p, _| tasks::timed_wait(p, Some(ns)))?;
            match d {
                Err(()) | Ok(None) => Some(SyscallAction::Return(0)),
                Ok(Some(d)) => Some(signal_interrupt(args, true).unwrap_or_else(|| {
                    tasks::block_and_retry(args.nr, &[crate::runq::WaitOn::Sleep], Some(d))
                })),
            }
        }
        _ => None,
    }
}

/// Readiness waits that block only once the handler found nothing ready:
/// `poll`/`ppoll`/`epoll_wait`/`epoll_pwait` with a nonzero timeout.
fn blocking_epilogue(args: &SyscallArgs, action: SyscallAction) -> SyscallAction {
    let SyscallAction::Return(ret) = action else {
        return action;
    };
    // F_SETLKW on a held range: sleep and retry until the holder unlocks,
    // closes or exits (polled every 1 ms), or a signal interrupts it.
    if args.nr == SYS_FCNTL && args.a2 == 7 && ret == -EAGAIN {
        return signal_interrupt(args, false).unwrap_or_else(|| {
            tasks::block_and_retry(
                args.nr,
                &[crate::runq::WaitOn::Sleep],
                Some(tasks::now_ns() + 1_000_000),
            )
        });
    }
    // The poll attempt is done; the timeout is a separate argument object
    // that may alias the fd array (per-object boundary, as in execve).
    hal::uaccess::ledger::begin();
    let timeout_ns: Option<Option<u64>> = match args.nr {
        SYS_POLL => Some(ms_timeout(args.a3)),
        SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => Some(ms_timeout(args.a4)),
        SYS_PPOLL => Some(if args.a3 == 0 {
            None
        } else {
            // Linux validates the timeout before polling: bad -> EINVAL
            // even when fds are ready.
            match timespec_ns(args.a3) {
                Ok(ns) => Some(ns),
                Err(e) => return SyscallAction::Return(e),
            }
        }),
        SYS_PSELECT6 => Some(if args.a5 == 0 {
            None
        } else {
            match timespec_ns(args.a5) {
                Ok(ns) => Some(ns),
                Err(e) => return SyscallAction::Return(e),
            }
        }),
        SYS_SELECT => Some(if args.a5 == 0 {
            None
        } else {
            match timeval_ns(args.a5) {
                Ok(ns) => Some(ns),
                Err(e) => return SyscallAction::Return(e),
            }
        }),
        _ => None,
    };
    let Some(timeout) = timeout_ns else {
        return action;
    };
    if ret != 0 || timeout == Some(0) {
        let d = cur_proc()
            .lock()
            .as_mut()
            .and_then(|p| p.task.wait_deadline.take());
        if ret == 0 {
            select_zero_sets(args);
        }
        select_remaining(args, d);
        return action;
    }
    match tasks::with_session(|p, _| tasks::timed_wait(p, timeout)) {
        Some(Ok(d)) => signal_interrupt(args, d.is_some()).unwrap_or_else(|| {
            let keyed = match args.nr {
                SYS_POLL | SYS_PPOLL => cur_proc()
                    .lock()
                    .as_ref()
                    .and_then(|p| p.poll_wait_keys(args.a1, args.a2)),
                SYS_EPOLL_WAIT | SYS_EPOLL_PWAIT => cur_proc()
                    .lock()
                    .as_ref()
                    .and_then(|p| p.epoll_wait_keys(args.a1)),
                _ => None,
            };
            match keyed {
                Some(keys) => tasks::block_and_retry(args.nr, &keys, d),
                None => tasks::block_and_retry(args.nr, &[tasks::IO], d),
            }
        }),
        Some(Err(())) => {
            // Deadline passed with nothing ready: `select` reports 0 left.
            select_zero_sets(args);
            select_remaining(args, Some(0));
            action
        }
        _ => action,
    }
}

/// A `select`/`pselect6` that returns 0 clears every fd_set it was given.
/// `sys_select` leaves them alone while nothing is ready so a blocked
/// retry still sees the caller's request.
fn select_zero_sets(args: &SyscallArgs) {
    if !matches!(args.nr, SYS_SELECT | SYS_PSELECT6) {
        return;
    }
    let Ok(n) = crate::timedwait::select_nfds(args.a1 as i64, MAX_FDS) else {
        return;
    };
    let zero = [0u8; MAX_FDS / 8 + 8];
    let len = crate::timedwait::fdset_bytes(n);
    for ptr in [args.a2, args.a3, args.a4] {
        if ptr != 0 {
            let _ = copy_out_current(ptr, &zero[..len]);
        }
    }
}

/// Linux `select` writes the unslept time back into its `timeval`
/// (`pselect6` leaves its timespec alone). `deadline` is the parked wait's
/// deadline, or `None` when the call never slept.
fn select_remaining(args: &SyscallArgs, deadline: Option<u64>) {
    if args.nr != SYS_SELECT || args.a5 == 0 {
        return;
    }
    let Some(d) = deadline else { return };
    let left = d.saturating_sub(tasks::now_ns());
    let (sec, usec) = crate::timedwait::ns_to_timeval(left);
    let mut tv = [0u8; 16];
    tv[..8].copy_from_slice(&sec.to_le_bytes());
    tv[8..].copy_from_slice(&usec.to_le_bytes());
    let _ = copy_out_current(args.a5, &tv);
}

fn timeval_ns(ptr: u64) -> Result<u64, i64> {
    let mut tv = [0u8; 16];
    copy_in_current(ptr, &mut tv)?;
    crate::timedwait::select_timeval_ns(decode::i64_at(&tv, 0), decode::i64_at(&tv, 8))
}

/// Millisecond `int` timeout: negative means infinite.
fn ms_timeout(raw: u64) -> Option<u64> {
    let ms = raw as i64 as i32;
    (ms >= 0).then(|| ms as u64 * 1_000_000)
}

/// Internal marker for "terminated by signal" in serialized child statuses.
/// Exit codes are masked to 8 bits, so they never carry this bit.
const SIGNALED: i32 = 0x1_0000;
/// Internal status of a process killed by an unresolved user fault (SIGSEGV).
pub const SIGSEGV_STATUS: i32 = SIGNALED | 11;

/// `hal` fatal-trap hook: the faulting task dies with `sig` (like the default
/// action of an unhandled SIGSEGV); keep running the rest of the session.
pub fn user_fault_hook(sig: i32) -> Option<(hal::syscall::UserRegs, u64)> {
    if tasks::lease::fatal_hook_merged() {
        return None;
    }
    // A #PF at cgroup memory.max is a memcg OOM kill: SIGKILL, not SIGSEGV.
    let bus = cur_proc().lock().as_ref().is_some_and(|p| {
        p.fault_sigbus
            .swap(false, core::sync::atomic::Ordering::Relaxed)
    });
    let sig = if memcg_oom_kill_current() {
        SIGKILL as i32
    } else if bus && sig == 11 {
        SIGBUS as i32
    } else {
        sig
    };
    let a = tasks::exit_process(SIGNALED | (sig & 0x7f));
    hal::kprintln!(
        "[probe] fault hook switch={}",
        matches!(a, SyscallAction::SwitchTask { .. })
    );
    match a {
        SyscallAction::SwitchTask { regs, pml4 } => Some((regs, pml4)),
        _ => None,
    }
}
/// `hal` synchronous-fault hook (Linux `force_sig_fault`): if the task has
/// a handler for the fault signal and does not block it, build an
/// `rt_sigframe` (siginfo si_code/si_addr, sigcontext trapno/err/cr2, full
/// interrupted GPR + FP image) and return the handler entry registers.
/// Otherwise reset a blocked/ignored disposition to SIG_DFL and return
/// `None`, so `user_fault_hook` applies the default (fatal) action.
pub fn user_signal_hook(
    f: &hal::syscall::UserFault,
    regs: &hal::syscall::UserRegs,
) -> Option<hal::syscall::UserRegs> {
    let bus = cur_proc()
        .lock()
        .as_ref()
        .is_some_and(|p| p.fault_sigbus.load(core::sync::atomic::Ordering::Relaxed));
    // A shared file page past EOF: SIGBUS, BUS_ADRERR, si_addr = the address.
    let bus_fault;
    let f = if bus && f.sig == 11 {
        bus_fault = hal::syscall::UserFault {
            sig: SIGBUS as i32,
            code: 2,
            addr: f.cr2,
            ..*f
        };
        &bus_fault
    } else {
        f
    };
    let sig = f.sig as u64;
    // A leased thread's fault: its owner re-executes it with the process.
    if tasks::lease::fault(regs) {
        return None;
    }
    if !(1..=64).contains(&sig) {
        return None;
    }
    let mut guard = cur_proc().lock();
    let proc = guard.as_mut()?;
    // A #PF at cgroup memory.max is a memcg OOM kill, never a catchable SIGSEGV.
    if proc.memcg_oom.load(core::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let bit = signal::sigbit(sig);
    let act = proc.sigact.get(sig);
    let force_default = |proc: &mut ProcessContext| {
        proc.sigact.set(sig, signal::SigAction::default());
        proc.sig_blocked &= !bit;
    };
    if !signal::fault_uses_handler(act.handler, proc.sig_blocked, sig) {
        force_default(proc);
        return None;
    }
    let (fp_img, fp_len) = regs.fx_state.to_sigframe();
    let (frame, fp) = signal::frame_layout(regs.rsp, fp_len as u64);
    let old_mask = proc.sig_blocked;
    let info = signal::fault_siginfo(f);
    let mut bytes = signal::build_frame(regs, act.restorer, fp, fp_len > 512, old_mask, &info);
    signal::set_fault_context(&mut bytes, f);
    let ok = act.flags & signal::SA_RESTORER != 0
        && proc.copy_out(fp, &fp_img[..fp_len]).is_ok()
        && proc.copy_out(frame, &bytes).is_ok();
    if !ok {
        // Linux: an unwritable frame is a forced (uncatchable) SIGSEGV.
        force_default(proc);
        return None;
    }
    let mut block = act.mask;
    if act.flags & signal::SA_NODEFER == 0 {
        block |= bit;
    }
    proc.sig_blocked = (old_mask | block) & !signal::UNBLOCKABLE;
    if act.flags & signal::SA_RESETHAND != 0 {
        proc.sigact.set(sig, signal::SigAction::default());
    }
    let mut h = *regs;
    h.rcx = act.handler;
    h.rsp = frame;
    h.rdi = sig;
    h.rsi = frame + signal::INFO_OFF;
    h.rdx = frame + signal::UC_OFF;
    h.rax = 0;
    h.r11 &= !(1 << 10 | 1 << 8 | 1 << 18); // clear DF, TF, AC
    h.iret = false;
    h.fx_state = hal::syscall::FxState::new();
    Some(h)
}

const SIGKILL: u64 = 9;
const SIGBUS: u64 = 7;
const SIGSTOP: u64 = 19;

/// If the current process hit cgroup `memory.max` (user #PF or a syscall's
/// usercopy fault), consume the flag and account a memcg OOM kill. Linux's
/// memcg OOM killer picks the largest task in the cgroup; a tenant workspace
/// is one cgroup, and the faulting task is the one we can kill without
/// another task's state, so it is the victim. Returns whether to SIGKILL.
fn memcg_oom_kill_current() -> bool {
    let oom = cur_proc().lock().as_ref().is_some_and(|p| {
        p.memcg_oom
            .swap(false, core::sync::atomic::Ordering::Relaxed)
    });
    if oom {
        if let Some(k) = memcg_slot(&MEMCG_OOM_KILLS, hal::mm::current_domain()) {
            k.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        hal::kprintln!("[memcg] memory.max reached: OOM kill (SIGKILL)");
    }
    oom
}

/// Linux `wait4` status word for an internal child status.
fn linux_wait_status(code: i32) -> i32 {
    if code & SIGNALED != 0 {
        code & 0x7f
    } else {
        (code & 0xff) << 8
    }
}

/// Signals whose default action terminates the process (no core/stop/ignore split).
fn default_terminates(sig: u64) -> bool {
    matches!(sig, 1..=16 | 24..=27 | 29..=31 | 34..=64)
}

/// `kill`/`tgkill` aimed at the caller with a default-disposition terminating
/// signal. Other targets remain accepted no-ops until real delivery exists.
fn self_kill_terminates(args: &SyscallArgs) -> Option<i32> {
    let guard = cur_proc().lock();
    let proc = guard.as_ref()?;
    let (sig, tid) = signal_target(proc, args)?;
    let handler = proc.sigact.get(sig).handler;
    // A fatal default action kills the whole process unless the receiving
    // thread (or, process-directed, every thread) blocks it.
    let bit = signal::sigbit(sig);
    let blocked = match tid {
        Some(t) => proc.thread_blocked(t).is_some_and(|m| m & bit != 0),
        None => proc.all_threads_block(bit),
    };
    if sig == SIGKILL || (handler == signal::SIG_DFL && !blocked && default_terminates(sig)) {
        return Some(SIGNALED | sig as i32);
    }
    None
}

/// Queue a self-directed `kill`/`tgkill` that was not fatal. Delivery runs in
/// `deliver_pending_signal` after the syscall returns 0.
fn queue_self_signal(proc: &mut ProcessContext, args: &SyscallArgs) -> i64 {
    let tid_arg = match args.nr {
        SYS_TKILL => Some(args.a1),
        SYS_TGKILL => Some(args.a2),
        _ => None,
    };
    let sig_arg = match args.nr {
        SYS_KILL => args.a2,
        SYS_TKILL => args.a2,
        _ => args.a3,
    };
    if sig_arg > 64 {
        return -EINVAL;
    }
    if let Some(t) = tid_arg {
        if t as i64 <= 0 || (args.nr == SYS_TGKILL && args.a1 as i64 <= 0) {
            return -EINVAL;
        }
        if proc.thread_blocked(t).is_none() {
            return -crate::proc::ESRCH;
        }
    }
    let Some((sig, tid)) = signal_target(proc, args) else {
        return 0;
    };
    let h = proc.sigact.get(sig).handler;
    if h == signal::SIG_IGN || (h == signal::SIG_DFL && !default_terminates(sig)) {
        return 0;
    }
    let bit = signal::sigbit(sig);
    if tid.is_none() {
        proc.sig_tkill &= !bit;
    } else {
        proc.sig_tkill |= bit;
    }
    proc.post_signal(sig, tid);
    0
}

/// Resolve a `kill`/`tgkill`/`tkill` aimed at this process: the signal and,
/// for thread-directed calls, the target tid. `None` when it targets another
/// process, a foreign thread, or is signal 0 (existence probe).
fn signal_target(proc: &ProcessContext, args: &SyscallArgs) -> Option<(u64, Option<u64>)> {
    crate::ownership::self_signal_target(
        args.nr,
        (args.a1, args.a2, args.a3),
        (proc.pid, proc.vpid, proc.active_tid),
        |t| proc.thread_blocked(t).is_some(),
    )
}

impl ProcessContext {
    /// Signals the active thread can take now (process-wide or its own).
    fn ready_signals(&self) -> u64 {
        (self.sig_pending | self.thread_pending) & !self.sig_blocked
    }

    /// Every pending signal, blocked or not (what a signalfd can read).
    fn pending_signals(&self) -> u64 {
        self.sig_pending | self.thread_pending
    }

    /// Dequeue the lowest pending signal in `mask` (thread-directed first).
    fn take_pending_signal(&mut self, mask: u64) -> Option<u64> {
        crate::signal::take_pending(&mut self.thread_pending, &mut self.sig_pending, mask)
    }

    /// Blocked mask of thread `tid` in this process (`None`: no such thread).
    fn thread_blocked(&self, tid: u64) -> Option<u64> {
        if tid == self.active_tid {
            return Some(self.sig_blocked);
        }
        self.runnable
            .iter()
            .chain(self.futex_parked.iter().map(|e| &e.2))
            .chain(self.leased.iter().map(|e| &e.1))
            .find(|t| t.tid == tid)
            .map(|t| t.sig_blocked)
    }

    fn all_threads_block(&self, bit: u64) -> bool {
        self.sig_blocked & bit != 0
            && self.runnable.iter().all(|t| t.sig_blocked & bit != 0)
            && self.futex_parked.iter().all(|e| e.2.sig_blocked & bit != 0)
            && self.leased.iter().all(|e| e.1.sig_blocked & bit != 0)
    }

    /// Linux `EPIPE` from a write to a pipe or socket also sends the writing
    /// thread SIGPIPE, unless `send`/`sendto`/`sendmsg` passed MSG_NOSIGNAL.
    fn raise_sigpipe(&mut self, args: &SyscallArgs) {
        const MSG_NOSIGNAL: u64 = 0x4000;
        const SIGPIPE: u64 = 13;
        let flags = match args.nr {
            SYS_SENDTO => args.a4,
            SYS_SENDMSG => args.a3,
            SYS_SENDMMSG => args.a4,
            SYS_WRITE | SYS_WRITEV | SYS_PWRITE64 | SYS_PWRITEV | SYS_PWRITEV2 | SYS_SPLICE
            | SYS_SENDFILE => 0,
            _ => return,
        };
        if flags & MSG_NOSIGNAL != 0 || self.sigact.get(SIGPIPE).handler == signal::SIG_IGN
        {
            return;
        }
        self.sig_tkill |= signal::sigbit(SIGPIPE);
        self.post_signal(SIGPIPE, Some(self.active_tid));
    }

    /// Make `sig` pending as Linux `complete_signal` does: a thread-directed
    /// signal goes to that thread; a process-directed one stays shared and
    /// wakes a thread that does not block it (the active one first). A
    /// woken thread parked in `FUTEX_WAIT` re-issues the call, which then
    /// sees the signal and returns `EINTR` or restarts after the handler.
    fn post_signal(&mut self, sig: u64, tid: Option<u64>) {
        // Readiness of this process's signalfds (keyed wait).
        pipe_wake::note(tasks::sig_key(self.pid));
        // A fresh post replaces any queued siginfo (sigqueueinfo re-adds it).
        self.sig_qinfo.retain(|e| e.0 != sig);
        let bit = signal::sigbit(sig);
        match tid {
            Some(t) if t != self.active_tid => {
                if let Some(th) = self.runnable.iter_mut().find(|th| th.tid == t) {
                    th.sig_pending |= bit;
                } else if let Some(e) = self.leased.iter_mut().find(|e| e.1.tid == t) {
                    // Merged back at its next tick, then delivered.
                    tasks::lease::edit_pending(&mut e.1.sig_pending, bit, true);
                    tasks::lease::recall(e.0);
                } else if let Some(i) = self.futex_parked.iter().position(|e| e.2.tid == t) {
                    self.futex_parked[i].2.sig_pending |= bit;
                    self.unpark_for_signal(i);
                }
            }
            Some(_) => self.thread_pending |= bit,
            None => {
                self.sig_pending |= bit;
                let active_takes = self.sig_blocked & bit == 0;
                let runnable_takes = self.runnable.iter().any(|t| t.sig_blocked & bit == 0);
                if !active_takes && !runnable_takes {
                    if let Some(i) = self
                        .futex_parked
                        .iter()
                        .position(|e| e.2.sig_blocked & bit == 0)
                    {
                        self.unpark_for_signal(i);
                    }
                }
            }
        }
    }

    /// Move a futex-parked sibling to the run list, rewound to re-issue its
    /// `FUTEX_WAIT` so the signal check on entry ends or restarts the wait.
    fn unpark_for_signal(&mut self, i: usize) {
        let (_, _, mut t) = self.futex_parked.remove(i);
        t.regs.rcx -= 2;
        t.regs.rax = SYS_FUTEX;
        self.runnable.push_back(t);
    }
}

/// Deliver the lowest pending unblocked signal on return to Ring 3, building
/// a Linux `rt_sigframe` (siginfo, ucontext, XSAVE `_fpstate`) on the user
/// stack. `ret` is the interrupted syscall's result, saved as `uc.rax`.
/// Out of line so the ~1.2 KiB `UserRegs` images never sit on the hot
/// `handle_syscall` frame (the nested-exec chain is stack-bound in debug).
#[inline(never)]
fn maybe_deliver_signal(ret: i64, action: &mut SyscallAction) {
    // A usercopy CoW break hit memory.max during this syscall: memcg OOM.
    let usercopy_oom = hal::uaccess::take_memcg_oom();
    let (pending, oom) = cur_proc().lock().as_mut().map_or((false, false), |p| {
        tasks::poll_remote_signals(p);
        if usercopy_oom {
            p.memcg_oom
                .store(true, core::sync::atomic::Ordering::Relaxed);
        }
        (
            p.ready_signals() != 0,
            p.memcg_oom.load(core::sync::atomic::Ordering::Relaxed),
        )
    });
    if oom && memcg_oom_kill_current() {
        *action = exit_current(SIGNALED | SIGKILL as i32);
        return;
    }
    if pending {
        // Signal-frame setup is its own work, not the syscall's: a poll
        // interrupted by a handler must not be charged the frame copy-out
        // (K-p5 `cout_b <= cin_b`).
        let _cost = hal::cost::scope(hal::cost::OP_OTHER);
        deliver_pending_signal(ret, action, false);
    }
}

const SIGALRM: u64 = 14;

/// Raise SIGALRM once the process's `ITIMER_REAL` has expired.
fn raise_alarm(p: &mut ProcessContext) {
    if p.real_timer.deadline.is_none() || !p.real_timer.fire(tasks::now_ns()) {
        return;
    }
    let h = p.sigact.get(SIGALRM).handler;
    if h != signal::SIG_IGN {
        p.sig_tkill &= !signal::sigbit(SIGALRM);
        p.post_signal(SIGALRM, None);
    }
}

/// A timed or blocking wait is about to sleep: if an unblocked signal is
/// pending, end the wait the way Linux does once a handler runs (signal(7)):
/// `-EINTR` (poll/select/epoll, timed futex, abstime sleeps), `-EINTR` with
/// the unslept time in `*rem` (relative sleeps), or a transparent restart
/// (untimed futex under SA_RESTART). `None` means block as usual.
pub(super) fn signal_interrupt(args: &SyscallArgs, timed: bool) -> Option<SyscallAction> {
    use crate::timedwait::{OnSignal, on_signal};
    let mut guard = cur_proc().lock();
    let proc = guard.as_mut()?;
    raise_alarm(proc);
    let ready = proc.ready_signals();
    if ready == 0 {
        return None;
    }
    let sig = ready.trailing_zeros() as usize + 1;
    let act = proc.sigact.get(sig as u64);
    let op = match args.nr {
        SYS_FUTEX => args.a2,
        SYS_CLOCK_NANOSLEEP => args.a2,
        _ => 0,
    };
    let policy = if act.handler == signal::SIG_DFL {
        OnSignal::Eintr // fatal: the process exits on delivery anyway
    } else {
        on_signal(args.nr, op, timed, act.flags & signal::SA_RESTART != 0)
    };
    let deadline = proc.task.wait_deadline.take();
    drop(guard);
    match policy {
        OnSignal::Restart => {
            let mut out = SyscallAction::Return(0);
            deliver_pending_signal(args.nr as i64, &mut out, true);
            Some(out)
        }
        OnSignal::Eintr => {
            select_remaining(args, deadline);
            Some(SyscallAction::Return(-crate::timedwait::EINTR))
        }
        OnSignal::EintrWithRemaining => {
            let rem = if args.nr == SYS_NANOSLEEP {
                args.a2
            } else {
                args.a4
            };
            if rem != 0 {
                let left = deadline.map_or(0, |d| d.saturating_sub(tasks::now_ns()));
                let (sec, nsec) = crate::timedwait::ns_to_timespec(left);
                let mut ts = [0u8; 16];
                ts[..8].copy_from_slice(&sec.to_le_bytes());
                ts[8..].copy_from_slice(&nsec.to_le_bytes());
                if copy_out_current(rem, &ts).is_err() {
                    return Some(SyscallAction::Return(-EFAULT));
                }
            }
            Some(SyscallAction::Return(-crate::timedwait::EINTR))
        }
    }
}

/// `alarm`, `setitimer`, `getitimer` on `ITIMER_REAL` (others are EINVAL).
fn sys_itimer(args: &SyscallArgs) -> i64 {
    const ITIMER_REAL: u64 = 0;
    let now = tasks::now_ns();
    let mut guard = cur_proc().lock();
    let Some(proc) = guard.as_mut() else {
        return -ENOSYS;
    };
    raise_alarm(proc);
    let tv = |ns: u64| {
        let (s, u) = crate::timedwait::ns_to_timeval(ns);
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&s.to_le_bytes());
        b[8..].copy_from_slice(&u.to_le_bytes());
        b
    };
    match args.nr {
        SYS_ALARM => {
            let ns = (args.a1 as u32 as u64).saturating_mul(crate::timedwait::NSEC_PER_SEC);
            let (left, _) = proc.real_timer.set(now, ns, 0);
            crate::timedwait::alarm_secs_left(left) as i64
        }
        SYS_GETITIMER | SYS_SETITIMER if args.a1 > 2 => -EINVAL,
        // ITIMER_VIRTUAL / ITIMER_PROF: CPU-time timers are never armed (an
        // arming setitimer stays EINVAL below), so they read as disarmed.
        SYS_GETITIMER if args.a1 != ITIMER_REAL => match proc.copy_out(args.a2, &[0u8; 32]) {
            Ok(()) => 0,
            Err(_) => -EFAULT,
        },
        SYS_GETITIMER => {
            let mut out = [0u8; 32];
            out[..16].copy_from_slice(&tv(proc.real_timer.interval));
            out[16..].copy_from_slice(&tv(proc.real_timer.left(now)));
            match proc.copy_out(args.a2, &out) {
                Ok(()) => 0,
                Err(_) => -EFAULT,
            }
        }
        _ => {
            let mut new = [0u8; 32];
            if args.a2 != 0 && proc.copy_in(args.a2, &mut new).is_err() {
                return -EFAULT;
            }
            let f = |b: &[u8]| {
                crate::timedwait::timeval_ns(decode::i64_at(&b, 0), decode::i64_at(&b, 8))
            };
            let (interval, value) = match (f(&new[..16]), f(&new[16..])) {
                (Ok(i), Ok(v)) => (i, v),
                _ => return -EINVAL,
            };
            let (left, old_int) = if args.a1 != ITIMER_REAL {
                if value != 0 {
                    return -EINVAL;
                }
                (0, 0)
            } else {
                proc.real_timer.set(now, value, interval)
            };
            if args.a3 != 0 {
                let mut out = [0u8; 32];
                out[..16].copy_from_slice(&tv(old_int));
                out[16..].copy_from_slice(&tv(left));
                if proc.copy_out(args.a3, &out).is_err() {
                    return -EFAULT;
                }
            }
            0
        }
    }
}

#[inline(never)]
fn deliver_pending_signal(ret: i64, out: &mut SyscallAction, rewind: bool) {
    let mut guard = cur_proc().lock();
    let Some(proc) = guard.as_mut() else { return };
    let Some((sig, bit)) = signal::next_delivery(
        proc.thread_pending, proc.sig_pending, proc.sig_blocked,
    ) else {
        return;
    };
    // Thread-directed instances are taken before the shared one.
    if proc.thread_pending & bit != 0 {
        proc.thread_pending &= !bit;
    } else {
        proc.sig_pending &= !bit;
    }
    let act = proc.sigact.get(sig);
    let pid = proc.pid;
    // A blocked ignored signal stays queued (signalfd can read it); once
    // unblocked it is discarded, never fatal.
    if act.handler == signal::SIG_IGN
        || (act.handler == signal::SIG_DFL && signal::default_ignored(sig))
    {
        return;
    }
    if act.handler == signal::SIG_DFL {
        drop(guard);
        *out = exit_current(SIGNALED | sig as i32);
        return;
    }
    let mut regs = hal::syscall::current_user_regs();
    regs.rax = ret as u64;
    if rewind {
        // SA_RESTART: sigreturn lands back on the `syscall` instruction.
        regs.rcx -= 2;
    }
    let (fp_img, fp_len) = regs.fx_state.to_sigframe();
    // SA_ONSTACK: switch to the alternate stack unless already on it.
    const SA_ONSTACK: u64 = 0x0800_0000;
    let (ss_sp, ss_size, _) = proc.altstack;
    let on_alt = ss_size != 0 && regs.rsp.wrapping_sub(ss_sp) < ss_size;
    let base = if act.flags & SA_ONSTACK != 0 && ss_size != 0 && !on_alt {
        ss_sp.wrapping_add(ss_size)
    } else {
        regs.rsp
    };
    let (frame, fp) = signal::frame_layout(base, fp_len as u64);
    // rt_sigsuspend: the handler runs under the temporary mask, sigreturn
    // restores the caller's.
    let old_mask = proc.sigsuspend_saved.take().unwrap_or(proc.sig_blocked);
    let cur_mask = proc.sig_blocked;
    let info = match proc.sig_qinfo.iter().position(|e| e.0 == sig) {
        Some(i) => proc.sig_qinfo.swap_remove(i).1,
        None => signal::kill_siginfo(sig, if proc.sig_tkill & bit != 0 { -6 } else { 0 }, pid),
    };
    let bytes = signal::build_frame(&regs, act.restorer, fp, fp_len > 512, old_mask, &info);
    let ok = act.flags & signal::SA_RESTORER != 0
        && proc.copy_out(fp, &fp_img[..fp_len]).is_ok()
        && proc.copy_out(frame, &bytes).is_ok();
    if !ok {
        // Linux force_sigsegv: the frame cannot be built.
        drop(guard);
        *out = exit_current(SIGSEGV_STATUS);
        return;
    }
    let mut block = act.mask;
    if act.flags & signal::SA_NODEFER == 0 {
        block |= bit;
    }
    proc.sig_blocked = (cur_mask | block) & !signal::UNBLOCKABLE;
    if act.flags & signal::SA_RESETHAND != 0 {
        proc.sigact.set(sig, signal::SigAction::default());
    }
    let mut h = regs;
    h.rcx = act.handler;
    h.rsp = frame;
    h.rdi = sig;
    h.rsi = frame + signal::INFO_OFF;
    h.rdx = frame + signal::UC_OFF;
    h.rax = 0;
    h.r11 &= !(1 << 10 | 1 << 8 | 1 << 18); // clear DF, TF, AC
    h.fx_state = hal::syscall::FxState::new();
    *out = SyscallAction::SwitchThread(h);
}

/// `rt_sigreturn`: restore registers, sigmask and FP/AVX state from the
/// `ucontext` at the user RSP. A bad frame is a SIGSEGV, never a panic.
#[inline(never)]
fn sys_rt_sigreturn() -> SyscallAction {
    let base = hal::syscall::current_user_regs();
    let mut uc = [0u8; signal::UC_SIZE];
    let restored = {
        let mut guard = cur_proc().lock();
        let Some(proc) = guard.as_mut() else {
            return SyscallAction::Exit(SIGSEGV_STATUS);
        };
        if proc.copy_in(base.rsp, &mut uc).is_err() {
            None
        } else {
            let r = signal::parse_ucontext(&uc, &base);
            let mut fp = [0u8; hal::syscall::SIGFRAME_FP_MAX];
            let n = hal::syscall::FxState::sigframe_size();
            let fx = if r.fpstate == 0 {
                Some(hal::syscall::FxState::new())
            } else if proc.copy_in(r.fpstate, &mut fp[..n]).is_ok() {
                hal::syscall::FxState::from_sigframe(&fp[..n])
            } else {
                None
            };
            let valid = hal::privilege::checked_return_state(
                r.regs.rcx,
                r.regs.r11,
                r.regs.rsp,
                r.regs.fs_base,
            )
            .is_some();
            match fx {
                Some(fx) if valid => {
                    proc.sig_blocked = r.mask;
                    let mut regs = r.regs;
                    regs.fx_state = fx;
                    Some(regs)
                }
                _ => None,
            }
        }
    };
    match restored {
        Some(regs) => SyscallAction::SwitchThread(regs),
        None => exit_current(SIGSEGV_STATUS),
    }
}

/// Terminate the current process (the scheduler resumes another task).
fn exit_current(status: i32) -> SyscallAction {
    SyscallAction::Exit(status)
}

/// Queue a `CLONE_THREAD` worker with a full 15-GPR `UserRegs` snapshot (`rax = 0`,
/// `rsp = child_stack`, `fs_base = tls`) for true `SyscallAction::SwitchThread` switching.
fn queue_clone_thread(
    flags: u64,
    child_stack: u64,
    parent_tidptr: u64,
    child_tidptr: u64,
    tls: u64,
) -> SyscallAction {
    const CLONE_SETTLS: u64 = 0x0008_0000;
    const CLONE_PARENT_SETTID: u64 = 0x0010_0000;
    const CLONE_CHILD_SETTID: u64 = 0x0100_0000;
    let mut child_regs = hal::syscall::current_user_regs();
    child_regs.rax = 0;
    child_regs.rsp = child_stack;
    if (flags & CLONE_SETTLS) != 0 {
        child_regs.fs_base = tls;
    }
    let tid = {
        let mut guard = cur_proc().lock();
        let Some(proc) = guard.as_mut() else {
            return SyscallAction::Return(-ENOSYS);
        };
        // Threads are tasks: charged to pids.max before creation.
        // Unique in the session: a tid never equals another process's pid.
        // Charge and id allocation share one lock and one refund point.
        let tid = match tasks::charge_thread_id() {
            Ok(t) => t as u64,
            Err(e) => return SyscallAction::Return(e),
        };
        let tid = proc.threads.spawn_thread_as(tid, child_stack, tls);
        proc.runnable.push_back(SavedThread {
            owner_turn: false,
            tid,
            wait_deadline: None,
            sig_blocked: proc.sig_blocked,
            sig_pending: 0,
            regs: child_regs,
            child_tidptr,
            flags,
        });
        tid
    };
    if (flags & CLONE_PARENT_SETTID) != 0 && parent_tidptr != 0 {
        let _ = copy_out_current(parent_tidptr, &(tid as i32).to_le_bytes());
    }
    if (flags & CLONE_CHILD_SETTID) != 0 && child_tidptr != 0 {
        let _ = copy_out_current(child_tidptr, &(tid as i32).to_le_bytes());
    }
    SyscallAction::Return(tid as i64)
}

/// Monotonic clock shared by `clock_gettime`, `gettimeofday` and `time`:
/// invariant-TSC nanoseconds (the same clock timed waits park against),
/// offset so it starts at 1 s, and strictly increasing across calls.
fn mono_ns() -> u64 {
    use core::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = tasks::user_clock_ns();
    let prev = LAST.fetch_max(now, Ordering::Relaxed);
    if prev >= now {
        LAST.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        now
    }
}

/// Anchor `CLOCK_REALTIME` to `unix_ns` at the current monotonic instant
/// (boot RTC seed and snapshot thaw resync).
pub(crate) fn seed_realtime(unix_ns: u64) {
    crate::clock::set_realtime(unix_ns, tasks::user_clock_ns());
    crate::vdso::publish(tasks::USER_CLOCK_OFFSET);
}

/// Control file for live snapshots (ARCHITECTURE §5.4, phase 1).
pub(crate) const SNAPSHOT_CTL: &str = "/proc/rk/snapshot";
/// `ioctl`s on [`SNAPSHOT_CTL`] (`'R' 'K'` + op). FREEZE returns the snapshot
/// id (0 in thawed clones); THAW(id) the clone pid; ROLLBACK(id) resets the
/// session namespace; DROP(id) frees it; STATS writes `u64[4]`
/// `{last_freeze_ns, last_thaw_ns, live, thaw_pml4_ns}` to `arg`.
const RK_SNAP_FREEZE: u64 = 0x524b_0001;
const RK_SNAP_THAW: u64 = 0x524b_0002;
const RK_SNAP_ROLLBACK: u64 = 0x524b_0003;
const RK_SNAP_DROP: u64 = 0x524b_0004;
const RK_SNAP_STATS: u64 = 0x524b_0005;
/// A thawed clone posts a 16-byte result for its parent (pipes to the
/// parent are cut on thaw): `arg` points at the bytes. Per session, at most
/// 64 uncollected per parent (`ENOSPC`); freed on collect, reap or parent exit.
const RK_SNAP_POST: u64 = 0x524b_0006;
/// The parent collects a child's posted result: `arg` points at
/// `{ u64 pid; u8 data[16]; }`. `ENOENT` if that child posted nothing.
const RK_SNAP_COLLECT: u64 = 0x524b_0007;
/// Serialize snapshot `id` into a sealed image: `arg` points at
/// `{ u64 id; u64 buf; u64 len; }`. Returns the image size; `ERANGE` (with
/// nothing written) if `len` is smaller, so `len = 0` queries the size.
const RK_SNAP_EXPORT: u64 = 0x524b_0008;
/// Verify and re-validate a sealed image: `arg` points at `{ u64 buf; u64
/// len; }`. Returns a new snapshot id owned by the caller (thaw with THAW).
/// `EINVAL` for a forged, corrupted or out-of-range image, `EPERM` for
/// another tenant's, `ENOMEM` past the caller's limits.
const RK_SNAP_IMPORT: u64 = 0x524b_0009;
const RK_SNAP_THAW_WORKER: u64 = 0x524b_000a;

/// Snapshot `ioctl`s, handled before `CURRENT_PROC` is taken for dispatch.
/// `None`: `fd` is not the control file (normal `ioctl` path, `ENOTTY`).
fn snapshot_ioctl(args: &SyscallArgs) -> Option<SyscallAction> {
    let (pid, ppid) = {
        let g = cur_proc().lock();
        let p = g.as_ref()?;
        match p.fds.get(args.a1 as usize).and_then(Option::as_ref) {
            Some(FdEntry::File { path, .. }) if path == SNAPSHOT_CTL => {
                if matches!(args.a2, RK_SNAP_EXPORT | RK_SNAP_IMPORT)
                    && p.snapshot_principal.is_none()
                {
                    // Reject before reading the request or reserving its image buffer.
                    return Some(SyscallAction::Return(-1)); // EPERM
                }
                (p.pid, p.task.parent)
            }
            _ => return None,
        }
    };
    Some(match args.a2 {
        RK_SNAP_FREEZE => tasks::freeze(args.a3),
        RK_SNAP_THAW => tasks::thaw(args.a3, None),
        // THAW_WORKER: { u64 snapshot; u32 worker_input; u32 worker_output; }
        RK_SNAP_THAW_WORKER => {
            let mut req = [0u8; 16];
            if let Err(e) = copy_in_current(args.a3, &mut req) {
                return Some(SyscallAction::Return(e));
            }
            tasks::thaw(
                decode::u64_at(&req, 0),
                Some((decode::u32_at(&req, 8), decode::u32_at(&req, 12))),
            )
        }
        RK_SNAP_ROLLBACK => SyscallAction::Return(tasks::rollback_files(args.a3)),
        RK_SNAP_DROP => SyscallAction::Return(tasks::drop_snapshot(args.a3, pid)),
        RK_SNAP_POST => {
            let mut b = [0u8; 16];
            SyscallAction::Return(match copy_in_current(args.a3, &mut b) {
                Err(e) => e,
                Ok(()) => tasks::mailbox_post(pid, ppid, b),
            })
        }
        RK_SNAP_COLLECT => {
            let mut req = [0u8; 24];
            if let Err(e) = copy_in_current(args.a3, &mut req) {
                return Some(SyscallAction::Return(e));
            }
            let want = decode::i64_at(&req, 0);
            let want = tasks::resolve_pid_current(want);
            let Some(b) = tasks::mailbox_collect(pid, want, false) else {
                return Some(SyscallAction::Return(-2)); // ENOENT
            };
            req[8..].copy_from_slice(&b);
            SyscallAction::Return(match copy_out_current(args.a3, &req) {
                Ok(()) => {
                    tasks::mailbox_collect(pid, want, true);
                    0
                }
                Err(e) => e,
            })
        }
        RK_SNAP_EXPORT => {
            let mut req = [0u8; 24];
            if let Err(e) = copy_in_current(args.a3, &mut req) {
                return Some(SyscallAction::Return(e));
            }
            let w = |i: usize| decode::u64_at(&req, i * 8);
            SyscallAction::Return(match tasks::export_snapshot(w(0), pid) {
                Err(e) => e,
                Ok(img) if (img.len() as u64) > w(2) => -34, // ERANGE
                Ok(img) => match copy_out_current(w(1), &img) {
                    Ok(()) => img.len() as i64,
                    Err(e) => e,
                },
            })
        }
        RK_SNAP_IMPORT => {
            let mut req = [0u8; 16];
            if let Err(e) = copy_in_current(args.a3, &mut req) {
                return Some(SyscallAction::Return(e));
            }
            let w = |i: usize| decode::u64_at(&req, i * 8);
            let len = w(1) as usize;
            if len > tasks::MAX_SNAPSHOT_IMAGE {
                return Some(SyscallAction::Return(-EINVAL));
            }
            let mut img = Vec::new();
            if img.try_reserve_exact(len).is_err() {
                return Some(SyscallAction::Return(-ENOMEM));
            }
            img.resize(len, 0);
            if let Err(e) = copy_in_current(w(0), &mut img) {
                return Some(SyscallAction::Return(e));
            }
            tasks::import_snapshot(&img)
        }
        RK_SNAP_STATS => {
            let mut out = [0u8; 32];
            for (i, v) in tasks::snapshot_stats().into_iter().enumerate() {
                out[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            SyscallAction::Return(match copy_out_current(args.a3, &out) {
                Ok(()) => 0,
                Err(e) => e,
            })
        }
        // Linux: an ioctl the file does not implement is ENOTTY, not EINVAL.
        _ => SyscallAction::Return(-ENOTTY),
    })
}

/// Read the CMOS RTC as Unix seconds (`None` if absent or invalid).
pub(crate) fn rtc_unix_seconds() -> Option<u64> {
    hal::rtc::read(0x32).and_then(|t| {
        crate::clock::unix_seconds(
            t.year as i64,
            t.month as u32,
            t.day as u32,
            t.hour as u32,
            t.min as u32,
            t.sec as u32,
        )
    })
}

/// Thaw resync: step `CLOCK_REALTIME` to the RTC only when it disagrees by
/// more than the RTC's 1 s resolution (a snapshot moved hosts or the host
/// clock was stepped); otherwise keep the finer TSC-derived wall clock so
/// REALTIME never jitters backward on a same-host thaw. Returns whether it stepped.
pub(crate) fn resync_realtime() -> bool {
    let Some(secs) = rtc_unix_seconds() else {
        return false;
    };
    let rtc_ns = secs.saturating_mul(1_000_000_000);
    if realtime_ns().abs_diff(rtc_ns) <= 2_000_000_000 {
        return false;
    }
    seed_realtime(rtc_ns);
    true
}

/// Build the vDSO pages (once, before the first exec maps them).
pub(crate) fn init_vdso() {
    crate::vdso::init(tasks::USER_CLOCK_OFFSET);
}

/// `CLOCK_REALTIME`: the monotonic timeline plus the RTC-seeded wall offset.
fn realtime_ns() -> u64 {
    mono_ns().wrapping_add(crate::clock::realtime_offset_ns())
}

/// Read a NULL-terminated array of user-space C strings (for `execve` `argv`/`envp`).
fn read_user_str_array(
    proc: &ProcessContext,
    arr_ptr: u64,
    max: usize,
) -> Result<Vec<String>, i64> {
    let mut out = Vec::new();
    if arr_ptr == 0 {
        return Ok(out);
    }
    let mut bytes = 0usize;
    for i in 0..max {
        let mut ptr_buf = [0u8; 8];
        let addr = arr_ptr.checked_add((i as u64) * 8).ok_or(-EFAULT)?;
        proc.copy_in(addr, &mut ptr_buf)?;
        let s_ptr = u64::from_le_bytes(ptr_buf);
        if s_ptr == 0 {
            return Ok(out);
        }
        let s = proc.read_user_cstr(s_ptr)?;
        bytes = bytes.checked_add(s.len() + 1).ok_or(-E2BIG)?;
        if bytes > 32 * 1024 {
            return Err(-E2BIG);
        }
        out.push(s);
    }
    Err(-E2BIG)
}

/// Synchronously execute a VFS-loaded ELF64 child in its own isolated per-process PML4,
/// with a forked CoW VFS, forwarded `argv`/`envp`, and re-seeded CSPRNG, then restore
/// the parent process and record the child's exit status for `wait4`.
fn handle_reentrant_execve(path_ptr: u64, argv_ptr: u64, envp_ptr: u64) -> SyscallAction {
    let Some(mut parent) = take_current_process() else {
        return SyscallAction::Return(-ENOSYS);
    };
    let path = match parent.read_user_cstr(path_ptr) {
        Ok(p) => p,
        Err(e) => {
            set_current_process(parent);
            return SyscallAction::Return(e);
        }
    };
    // `filename`, `argv` and `envp` are separate execve arguments that may
    // alias (argv[0] usually *is* filename). Like Linux (getname, then
    // copy_strings per array) each is fetched exactly once; the K-b1 ledger
    // checks re-fetches within one object, not aliasing across them.
    hal::uaccess::ledger::begin();
    let mut argv_owned = match read_user_str_array(&parent, argv_ptr, 1024) {
        Ok(args) => args,
        Err(e) => {
            set_current_process(parent);
            return SyscallAction::Return(e);
        }
    };
    if argv_owned.is_empty() {
        argv_owned.push(path.clone());
    }
    hal::uaccess::ledger::begin();
    let envp_owned = match read_user_str_array(&parent, envp_ptr, 1024) {
        Ok(env) => env,
        Err(e) => {
            set_current_process(parent);
            return SyscallAction::Return(e);
        }
    };
    let argv_refs: Vec<&str> = argv_owned.iter().map(|s| s.as_str()).collect();
    let envp_refs: Vec<&str> = envp_owned.iter().map(|s| s.as_str()).collect();

    // `/proc/self/exe` is a magic link to the running image (Linux
    // `proc_exe_link`); `execve` follows it like any symlink.
    let path = if path == "/proc/self/exe" && !parent.exe.is_empty() {
        parent.exe.clone()
    } else {
        path
    };
    // Linux `do_open_execat`/`may_open`: a non-regular file, or one with
    // no execute bit at all, is EACCES (even for root). Kernel-seeded
    // executables are 0755 (`vfs::default_seed_mode`).
    if let Ok(m) = parent.vfs.st_mode(&parent.cwd, &path) {
        if m & 0o170000 != 0o100000 || m & 0o111 == 0 {
            set_current_process(parent);
            return SyscallAction::Return(-EACCES);
        }
    }
    let elf_bytes = match parent.vfs.read_file(&parent.cwd, &path) {
        Ok(b) => b,
        Err(e) => {
            set_current_process(parent);
            return SyscallAction::Return(e.to_errno());
        }
    };
    // Linux reports a missing/unreadable image (ENOENT, EACCES) before any
    // resource limit; `Command::spawn` PATH search depends on that order.
    if !hal::syscall::has_user_entry_capacity() {
        set_current_process(parent);
        return SyscallAction::Return(-EAGAIN);
    }
    let session = match tasks::begin_session(&mut parent) {
        Ok(session) => session,
        Err(e) => {
            set_current_process(parent);
            return SyscallAction::Return(e);
        }
    };
    let parent_pml4 = paging::active_pml4();
    let Some(child_pml4) = paging::create_user_pml4() else {
        set_current_process(parent);
        return SyscallAction::Return(-ENOMEM);
    };
    paging::switch_pml4(child_pml4);
    let loaded = match crate::elf::load_elf64_with_interp_args_shared(
        &elf_bytes,
        &parent.vfs,
        &parent.cwd,
        &argv_refs,
        &envp_refs,
    ) {
        Ok(l) => l,
        Err(_) => {
            paging::switch_pml4(parent_pml4);
            let _ = paging::destroy_user_pml4(child_pml4);
            set_current_process(parent);
            return SyscallAction::Return(-8); // -ENOEXEC
        }
    };
    // execve keeps the caller's PID (including a vfork child's own PID).
    let child_pid = parent.pid;

    let mut child = ProcessContext::with_inet_ns(child_pid, CowVfs::new(0), parent.inet_ns.clone());
    child.snapshot_principal = parent.snapshot_principal;
    child.cwd = parent.cwd.clone();
    child.exe = CowVfs::normalize_path(&parent.cwd, &path).unwrap_or(path);
    if let Err(e) = child.inherit_fds(&parent, true) {
        return SyscallAction::Return(e);
    }
    // Zero-copy read-only ELF segments become file VMAs (path + offset), so
    // `/proc/self/maps`-style consumers and snapshot images see them as
    // file-backed instead of anonymous copies.
    let interp = crate::elf::parse_interp(&*elf_bytes).and_then(|i| {
        let p = CowVfs::normalize_path(&parent.cwd, &i).ok()?;
        Some((parent.vfs.read_file("/", &p).ok()?, Arc::<str>::from(p)))
    });
    let exe: Arc<str> = Arc::from(child.exe.as_str());
    for seg in &loaded.file_segs {
        let (data, path) = match (&interp, seg.interp) {
            (Some((d, p)), true) => (d.clone(), p.clone()),
            (None, true) => continue,
            (_, false) => (elf_bytes.clone(), exe.clone()),
        };
        child.mm().vmas.insert(Vma {
            start: seg.start,
            end: seg.end,
            flags: seg.flags,
            file_data: Some(data),
            file_off: seg.file_off,
            file_path: Some(path),
            shared: false,
            shm: None,
        });
    }
    // Linux execve: caught handlers reset to SIG_DFL; SIG_IGN, the blocked
    // mask and pending signals survive.
    for (c, p) in child.sigact.iter_mut().zip(parent.sigact.iter()) {
        if p.handler == signal::SIG_IGN {
            c.handler = signal::SIG_IGN;
        }
    }
    child.sig_blocked = parent.sig_blocked;
    child.sig_pending = parent.sig_pending | parent.thread_pending;
    child.sig_tkill = parent.sig_tkill;
    child.altstack = parent.altstack;
    child.rng.reseed_on_fork();
    tasks::exec_replace(session, parent, child, child_pml4, loaded)
}

/// Linux getname(): read a NUL-terminated user string of at most
/// PATH_MAX-1 bytes through `copy`, in chunks of up to 256 bytes that never
/// cross a page boundary. A chunk is wholly mapped or faults as one, so
/// bytes past the NUL are read only from the page holding it: EFAULT and
/// ENAMETOOLONG match a byte-wise read. One uaccess per chunk, not per
/// byte (e25ab37 did this; 72ca6bd's stale tree silently restored the
/// per-byte loop, so `cstr_copy_calls_are_chunked` pins the call count).
fn read_cstr_chunked(
    ptr: u64,
    mut copy: impl FnMut(u64, &mut [u8]) -> Result<(), i64>,
) -> Result<String, i64> {
    const PATH_MAX: usize = 4096;
    let mut out = Vec::with_capacity(64);
    let mut buf = [0u8; 256];
    while out.len() < PATH_MAX {
        let at = ptr.checked_add(out.len() as u64).ok_or(-EFAULT)?;
        let to_page = 4096 - (at & 4095) as usize;
        let k = buf.len().min(to_page).min(PATH_MAX - out.len());
        copy(at, &mut buf[..k])?;
        if let Some(z) = buf[..k].iter().position(|&b| b == 0) {
            // K-b1 audit: bytes past the NUL were read, not consumed.
            hal::uaccess::ledger::consumed_prefix(at, z + 1);
            out.extend_from_slice(&buf[..z]);
            return String::from_utf8(out).map_err(|_| -EINVAL);
        }
        out.extend_from_slice(&buf[..k]);
    }
    Err(-36) // -ENAMETOOLONG: no NUL within PATH_MAX, as Linux getname().
}

#[cfg(test)]
mod tests {
    #[test]
    fn drop_caches_is_host_only() {
        let admin = 1u64 << 21;
        assert!(super::may_drop_caches(0, true, admin));
        assert!(!super::may_drop_caches(3, true, admin), "thawed tenant");
        assert!(!super::may_drop_caches(0, false, admin), "new userns");
        assert!(
            !super::may_drop_caches(0, true, admin ^ u64::MAX),
            "no CAP_SYS_ADMIN"
        );
        // Through the real write path: a tenant gets EPERM, the cache stays.
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.task.ns = 7;
        assert_eq!(p.write_file_range(DROP_CACHES_PATH, 0, b"3"), Err(-1));
    }
    #[test]
    fn mkdirat_path_fd_survives_rename_but_not_removal() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.mkdir("/tmp", "box").unwrap();
        let fd = p.open_path("/tmp/box", O_PATH | O_DIRECTORY_FLAG).unwrap() as i64;
        p.vfs.rename("/tmp", "box", "moved", false).unwrap();
        p.vfs.mkdir("/tmp", "box").unwrap();
        assert_eq!(p.mkdir_at_raw(fd, "child".into(), 0o777), 0);
        assert_eq!(p.vfs.st_mode("/tmp/moved", "child").unwrap(), 0o40755);
        assert!(!p.vfs.is_dir("/tmp/box", "child"));
        p.vfs.rmdir("/tmp/moved", "child").unwrap();
        p.vfs.rmdir("/tmp", "moved").unwrap();
        p.vfs.mkdir("/tmp", "moved").unwrap();
        assert_eq!(p.mkdir_at_raw(fd, "child".into(), 0o700), -ENOENT);
        assert!(!p.vfs.is_dir("/tmp/moved", "child"));
    }

    /// User memory model for read_cstr_chunked: `mem` mapped at `base`,
    /// everything else faults. Returns (result, copy calls).
    fn cstr_run(base: u64, mem: &[u8], ptr: u64) -> (Result<String, i64>, usize) {
        let mut calls = 0;
        let r = super::read_cstr_chunked(ptr, |at, buf| {
            calls += 1;
            let Some(end) = at.checked_add(buf.len() as u64) else {
                return Err(-super::EFAULT);
            };
            if at < base || end > base + mem.len() as u64 {
                return Err(-super::EFAULT);
            }
            let o = (at - base) as usize;
            buf.copy_from_slice(&mem[o..o + buf.len()]);
            Ok(())
        });
        (r, calls)
    }

    #[test]
    fn cstr_copy_calls_are_chunked() {
        let base = 0x10000u64;
        let mut mem = alloc::vec![b'a'; 3 * 4096];
        // 60-byte path: one call (the per-byte loop made 61).
        mem[60] = 0;
        let (r, n) = cstr_run(base, &mem, base);
        assert_eq!(r.unwrap().len(), 60);
        assert_eq!(n, 1);
        // PATH_MAX-1 bytes starting mid-page: at most ceil(4095/256)+2 calls.
        mem[60] = b'a';
        mem[100 + 4095] = 0;
        let (r, n) = cstr_run(base, &mem, base + 100);
        assert_eq!(r.unwrap().len(), 4095);
        assert!(n <= 18, "{n} copy calls for a 4095-byte path");
        // PATH_MAX bytes without NUL: ENAMETOOLONG.
        mem[100 + 4095] = b'a';
        assert_eq!(cstr_run(base, &mem, base + 100).0, Err(-36));
    }

    #[test]
    fn cstr_faults_like_bytewise() {
        let base = 0x10000u64;
        let mut mem = alloc::vec![b'/'; 4096];
        // NUL in the last mapped byte: fine even though the next page is unmapped.
        mem[4095] = 0;
        assert_eq!(cstr_run(base, &mem, base + 4000).0.unwrap().len(), 95);
        // No NUL before the hole: EFAULT.
        mem[4095] = b'/';
        assert_eq!(cstr_run(base, &mem, base + 4000).0, Err(-super::EFAULT));
        // Non-UTF-8: EINVAL; pointer wrap: EFAULT.
        mem[4000] = 0xff;
        mem[4001] = 0;
        assert_eq!(cstr_run(base, &mem, base + 4000).0, Err(-super::EINVAL));
        assert_eq!(cstr_run(base, &mem, u64::MAX).0, Err(-super::EFAULT));
    }

    use super::*;

    /// mprotect's Linux ENOMEM rule: every page must be mapped (VMA, brk
    /// heap or stack window); a hole anywhere in the range fails.
    /// What glibc `get_nprocs` (sysfs online list) and `/proc/meminfo`
    /// parsers (sysinfo, jemalloc, build tools) expect.
    #[test]
    fn cpu_list_cpuinfo_meminfo_layout() {
        assert_eq!(render_cpu_list(1), "0\n");
        assert_eq!(render_cpu_list(4), "0-3\n");
        let c = render_cpuinfo(3);
        assert_eq!(c.matches("processor\t: ").count(), 3);
        assert!(c.contains("processor\t: 2\n") && c.ends_with("\n\n"));
        let m = render_meminfo();
        assert!(m.starts_with("MemTotal:"));
        for k in ["\nMemFree:", "\nMemAvailable:", "\nSwapTotal:"] {
            assert!(m.contains(k), "{k}");
        }
        assert!(m.lines().all(|l| l.contains(':')));
    }

    /// `/proc/{stat,loadavg,uptime,meminfo}` are served per reader from
    /// its `procview::TenantView`, not from host-wide counters.
    #[test]
    fn host_proc_files_are_tenant_views() {
        let p = ProcessContext::new(9, CowVfs::new(1 << 20));
        for f in [
            "/proc/stat",
            "/proc/loadavg",
            "/proc/uptime",
            "/proc/meminfo",
        ] {
            let d = p.file_data("/", f).expect(f);
            let mut b = alloc::vec![0u8; d.len()];
            d.read_at(0, &mut b);
            let t = core::str::from_utf8(&b).unwrap();
            let want = match f {
                "/proc/stat" => p.tenant_view().stat(),
                "/proc/loadavg" => p.tenant_view().loadavg(),
                "/proc/meminfo" => p.tenant_view().meminfo(),
                _ => {
                    assert!(t.ends_with(" 0.00\n"), "{t}");
                    continue;
                }
            };
            // Own CPU time keeps advancing between the two reads.
            let tail = |x: &str| x.split_once("intr").map(|(_, r)| String::from(r));
            if f == "/proc/stat" {
                assert!(t.starts_with("cpu  ") && tail(t) == tail(&want), "{t}");
            } else {
                assert_eq!(t, want, "{f}");
            }
        }
    }

    /// K-a: the fstat fast path (one resolve) is byte-identical to the
    /// per-field slow path wherever it answers, for every inode kind.
    #[test]
    fn fstat_fast_matches_slow() {
        let mut p = ProcessContext::new(9, CowVfs::new(1 << 20));
        p.vfs.mkdir("/", "/d").unwrap();
        p.vfs.write_file("/", "/d/f", b"hello world").unwrap();
        p.vfs.write_file("/", "/e", b"").unwrap();
        p.vfs.chmod("/", "/e", 0o600).unwrap();
        p.vfs.link("/", "/d/f", "/d/hard", false).unwrap();
        p.vfs.symlink(b"/d/f", "/", "/s").unwrap();
        let mut answered = 0;
        for path in ["/d", "/d/f", "/e", "/d/hard", "/s", "/", "/missing"] {
            let (mut fast, mut slow) = ([0u8; 144], [0u8; 144]);
            p.fstat_file_slow(path, &mut slow);
            if p.fstat_file_fast(path, &mut fast) {
                answered += 1;
                assert_eq!(fast, slow, "{path}");
            }
        }
        assert!(answered >= 4, "fast path must cover ordinary inodes");
    }

    /// K-p2: an open regular file's fd path is a handle key; the fast path
    /// answers it (no resolve, no alloc) byte-identically to the slow path,
    /// also after rename, hard link and unlink of the opened name.
    #[test]
    fn fstat_fast_answers_handles() {
        let mut p = ProcessContext::new(9, CowVfs::new(1 << 20));
        p.vfs.mkdir("/", "/d").unwrap();
        p.vfs.write_file("/", "/d/f", b"hello world").unwrap();
        p.vfs.write_file("/", "/d/g", b"xy").unwrap();
        let (hf, _tf) = p.vfs.open_handle("/d/f").unwrap();
        let (hg, _tg) = p.vfs.open_handle("/d/g").unwrap();
        let check = |p: &ProcessContext, h: &str| {
            let (mut fast, mut slow) = ([0u8; 144], [0u8; 144]);
            p.fstat_file_slow(h, &mut slow);
            assert!(p.fstat_file_fast(h, &mut fast), "{h:?}");
            assert_eq!(fast, slow, "{h:?}");
        };
        check(&p, &hf);
        p.vfs.rename("/", "/d/f", "/d/r", false).unwrap();
        p.vfs.link("/", "/d/r", "/d/l", false).unwrap();
        check(&p, &hf);
        p.vfs.unlink("/", "/d/g").unwrap();
        check(&p, &hg);
    }

    #[test]
    fn mprotect_range_must_be_fully_mapped() {
        let mut p = ProcessContext::new(9, CowVfs::new(4096));
        let b = USER_MMAP_BASE;
        p.mm().vmas.insert(Vma {
            start: b,
            end: b + 2 * PAGE_SIZE,
            flags: PageFlags::USER_RW,
            file_data: None,
            file_off: 0,
            file_path: None,
            shared: false,
            shm: None,
        });
        assert!(p.range_is_mapped(b, b + 2 * PAGE_SIZE));
        assert!(!p.range_is_mapped(b, b + 3 * PAGE_SIZE));
        assert!(!p.range_is_mapped(b + 4 * PAGE_SIZE, b + 5 * PAGE_SIZE));
        p.mm().brk_cur = USER_BRK_BASE + 3 * PAGE_SIZE;
        assert!(p.range_is_mapped(USER_BRK_BASE, USER_BRK_BASE + 3 * PAGE_SIZE));
        assert!(!p.range_is_mapped(USER_BRK_BASE, USER_BRK_BASE + 4 * PAGE_SIZE));
        let top = crate::elf::USER_STACK_TOP;
        assert!(p.range_is_mapped(top - 4 * PAGE_SIZE, top));
    }

    #[test]
    fn madvise_populate_errnos_match_linux() {
        let mut p = ProcessContext::new(9, CowVfs::new(4096));
        let b = USER_MMAP_BASE;
        let vma = |start, end, flags| Vma {
            start,
            end,
            flags,
            file_data: None,
            file_off: 0,
            file_path: None,
            shared: false,
            shm: None,
        };
        p.mm()
            .vmas
            .insert(vma(b, b + PAGE_SIZE, PageFlags::USER_NONE));
        p.mm()
            .vmas
            .insert(vma(b + PAGE_SIZE, b + 2 * PAGE_SIZE, PageFlags::USER_RO));
        // Unaligned start, unknown advice: EINVAL; empty range: 0.
        assert_eq!(p.sys_madvise(b + 1, 4096, 23), -EINVAL);
        assert_eq!(p.sys_madvise(b, 4096, 24), -EINVAL);
        assert_eq!(p.sys_madvise(b, 0, 23), 0);
        // PROT_NONE (read or write) and WRITE on read-only: EINVAL.
        assert_eq!(p.sys_madvise(b, 4096, 22), -EINVAL);
        assert_eq!(p.sys_madvise(b, 4096, 23), -EINVAL);
        assert_eq!(p.sys_madvise(b + PAGE_SIZE, 4096, 23), -EINVAL);
        // Hole: ENOMEM, also for a huge range (no O(len) walk before failing).
        assert_eq!(p.sys_madvise(b + 4 * PAGE_SIZE, 4096, 22), -ENOMEM);
        assert_eq!(p.sys_madvise(b + 4 * PAGE_SIZE, 1 << 46, 23), -ENOMEM);
        // Overflow / past user space: EINVAL.
        assert_eq!(p.sys_madvise(b, u64::MAX - 4096, 22), -EINVAL);
    }

    #[test]
    fn memcg_slot_fails_closed_on_invalid_domain() {
        assert!(memcg_slot(&MEMCG_CEILING, 0).is_none());
        assert!(memcg_slot(&MEMCG_CEILING, hal::mm::CHARGE_DOMAINS as u8).is_none());
        assert!(memcg_slot(&MEMCG_CEILING, u8::MAX).is_none());
        assert!(memcg_slot(&MEMCG_CEILING, 1).is_some());
        assert!(memcg_slot(&MEMCG_CEILING, hal::mm::CHARGE_DOMAINS as u8 - 1).is_some());
        // An invalid id's quota write is a no-op: nothing lands anywhere.
        let before: u64 = MEMCG_CEILING
            .iter()
            .map(|a| a.load(core::sync::atomic::Ordering::Relaxed).min(1))
            .sum();
        set_memcg_quota_for(0, 1);
        set_memcg_quota_for(hal::mm::CHARGE_DOMAINS as u8, 1);
        let after: u64 = MEMCG_CEILING
            .iter()
            .map(|a| a.load(core::sync::atomic::Ordering::Relaxed).min(1))
            .sum();
        assert_eq!(before, after);
    }

    #[test]
    fn memory_max_parses_like_linux() {
        assert_eq!(parse_memory_max(b"max\n"), Some(u64::MAX));
        assert_eq!(parse_memory_max(b"max"), Some(u64::MAX));
        assert_eq!(parse_memory_max(b"1000000\n"), Some(244));
        assert_eq!(parse_memory_max(b"0"), Some(0));
        assert_eq!(parse_memory_max(b"bogus\n"), None);
        assert_eq!(parse_memory_max(b"-1"), None);
        assert_eq!(render_memory_max(244), "999424\n");
        assert_eq!(render_memory_max(u64::MAX), "max\n");
    }

    fn sib(tid: u64, blocked: u64) -> SavedThread {
        SavedThread {
            owner_turn: false,
            tid,
            wait_deadline: None,
            sig_blocked: blocked,
            sig_pending: 0,
            regs: hal::syscall::UserRegs {
                rcx: 0x1002,
                ..Default::default()
            },
            child_tidptr: 0,
            flags: 0,
        }
    }

    #[test]
    fn thread_directed_signal_wakes_parked_futex_waiter() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.futex_parked.push((0x5000, None, sib(11, 0)));
        p.runnable.push_back(sib(12, 0));
        p.post_signal(10, Some(11));
        assert!(p.futex_parked.is_empty(), "woken out of FUTEX_WAIT");
        let t = p.runnable.back().unwrap();
        assert_eq!((t.tid, t.sig_pending), (11, signal::sigbit(10)));
        assert_eq!(
            (t.regs.rcx, t.regs.rax),
            (0x1000, SYS_FUTEX),
            "re-issues the wait"
        );
        assert_eq!(p.thread_pending | p.sig_pending, 0, "not the sender's");
        // Runnable sibling: marked, not moved.
        p.post_signal(12, Some(12));
        assert_eq!(p.runnable.front().unwrap().sig_pending, signal::sigbit(12));
        // Self-directed.
        p.post_signal(14, Some(10));
        assert_eq!(p.thread_pending, signal::sigbit(14));
        assert_eq!(p.ready_signals(), signal::sigbit(14));
    }

    #[test]
    fn process_signal_prefers_a_thread_that_does_not_block_it() {
        let bit = signal::sigbit(10);
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.futex_parked.push((0x5000, None, sib(11, bit)));
        p.futex_parked.push((0x6000, None, sib(12, 0)));
        // Active thread takes it: no wakeups.
        p.post_signal(10, None);
        assert_eq!(p.futex_parked.len(), 2);
        assert_eq!(p.ready_signals(), bit);
        // Active blocks it: the parked thread that does not is woken.
        p.sig_pending = 0;
        p.sig_blocked = bit;
        p.post_signal(10, None);
        assert_eq!(p.sig_pending, bit, "stays process-wide");
        assert_eq!(p.ready_signals(), 0);
        assert_eq!(p.futex_parked.len(), 1);
        assert_eq!(p.futex_parked[0].2.tid, 11);
        assert_eq!(p.runnable.back().unwrap().tid, 12);
        assert!(!p.all_threads_block(bit));
        p.runnable.clear();
        assert!(p.all_threads_block(bit));
    }

    #[test]
    fn kill_family_targets() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.runnable.push_back(sib(11, 0));
        let a = |nr, a1, a2, a3| SyscallArgs {
            nr,
            a1,
            a2,
            a3,
            a4: 0,
            a5: 0,
            a6: 0,
        };
        assert_eq!(signal_target(&p, &a(SYS_KILL, 10, 10, 0)), Some((10, None)));
        assert_eq!(signal_target(&p, &a(SYS_KILL, 0, 10, 0)), Some((10, None)));
        assert_eq!(signal_target(&p, &a(SYS_KILL, 99, 10, 0)), None);
        assert_eq!(
            signal_target(&p, &a(SYS_TGKILL, 10, 11, 10)),
            Some((10, Some(11)))
        );
        assert_eq!(
            signal_target(&p, &a(SYS_TKILL, 11, 10, 0)),
            Some((10, Some(11)))
        );
        assert_eq!(signal_target(&p, &a(SYS_TGKILL, 10, 11, 0)), None, "probe");
        assert_eq!(
            queue_self_signal(&mut p, &a(SYS_TGKILL, 10, 77, 10)),
            -crate::proc::ESRCH
        );
        assert_eq!(queue_self_signal(&mut p, &a(SYS_TKILL, 11, 65, 0)), -EINVAL);
        assert_eq!(queue_self_signal(&mut p, &a(SYS_TKILL, 0, 10, 0)), -EINVAL);
        // Default-ignored (SIGCHLD) is dropped; caught SIGUSR1 is queued.
        assert_eq!(queue_self_signal(&mut p, &a(SYS_TKILL, 11, 17, 0)), 0);
        assert_eq!(p.runnable[0].sig_pending, 0);
        p.sigact.get_mut(10).handler = 0x4000;
        assert_eq!(queue_self_signal(&mut p, &a(SYS_TKILL, 11, 10, 0)), 0);
        assert_eq!(p.runnable[0].sig_pending, signal::sigbit(10));
    }

    #[test]
    fn peer_observes_ranges_before_close_and_faults_do_not_publish() {
        let mut writer = ProcessContext::new(10, CowVfs::new(4096));
        let fd = writer.open_path("/tmp/late", O_CREAT | 2).unwrap();
        let mut reader = ProcessContext::new(11, writer.vfs.share());
        let read_fd = reader.open_path("/tmp/late", 0).unwrap();
        assert_eq!(writer.write_fd(fd, b"late"), Ok(4));
        let mut bytes = [0; 4];
        assert_eq!(reader.read_fd(read_fd, &mut bytes), Ok(4));
        assert_eq!(&bytes, b"late");
        let peer = reader.open_path("/tmp/late", 2).unwrap();
        assert_eq!(reader.write_fd(peer, b"L"), Ok(1));
        assert_eq!(writer.write_fd(fd, b"r"), Ok(1));
        assert_eq!(writer.sys_write(fd as u64, 0, 4), -EFAULT);
        assert_eq!(writer.sys_lseek(fd, 0, 1), 5);
        assert_eq!(writer.sys_pwrite64(fd, 0, 3, 0), -EFAULT);
        assert_eq!(writer.write_fd(fd, &[0; 4096]), Err(-ENOSPC));
        assert_eq!(writer.sys_lseek(fd, 0, 1), 5);
        writer.close_fd(fd).unwrap();
        assert_eq!(
            reader.vfs.read_file("/", "/tmp/late").unwrap().to_vec(),
            b"Later"
        );
    }

    #[test]
    fn shared_cursor_kernel_buffer_reads_claim_each_byte_once() {
        let mut p = ProcessContext::new(10, CowVfs::new(16384));
        let fd = p.open_path("/tmp/readers", O_CREAT | 2).unwrap();
        let input: Vec<u8> = (0..=255).collect();
        assert_eq!(p.write_fd(fd, &input), Ok(256));
        assert_eq!(p.sys_lseek(fd, 0, 0), 0);
        let barrier = std::sync::Barrier::new(4);
        let mut found = std::thread::scope(|scope| {
            let mut readers = Vec::new();
            for id in 0..4 {
                let mut peer = ProcessContext::new(11 + id, p.vfs.share());
                let alias = peer.alloc_fd(p.fd_entry(fd).unwrap().clone()).unwrap();
                let gate = &barrier;
                readers.push(scope.spawn(move || {
                    gate.wait();
                    let mut got = Vec::new();
                    let mut byte = [0];
                    while peer.read_fd(alias, &mut byte).unwrap() != 0 {
                        got.push(byte[0]);
                    }
                    got
                }));
            }
            readers
                .into_iter()
                .flat_map(|r| r.join().unwrap())
                .collect::<Vec<_>>()
        });
        found.sort_unstable();
        assert_eq!(found, input);
        assert_eq!(p.sys_lseek(fd, 0, 1), 256);
    }

    #[test]
    fn seek_overflow_preserves_shared_cursor() {
        let mut p = ProcessContext::new(10, CowVfs::new(16384));
        let fd = p.open_path("/tmp/seek", O_CREAT | 2).unwrap();
        let alias = p.sys_dup(fd) as usize;
        assert_eq!(p.sys_lseek(fd, i64::MAX, 0), i64::MAX);
        assert_eq!(p.sys_lseek(alias, 1, 1), -EINVAL);
        assert_eq!(p.sys_lseek(fd, 0, 1), i64::MAX);
        assert_eq!(p.sys_lseek(alias, -1, 1), i64::MAX - 1);
    }

    #[test]
    fn concurrent_shared_cursor_records() {
        let mut p = ProcessContext::new(10, CowVfs::new(16384));
        let fd = p.open_path("/tmp/records", O_CREAT | 2).unwrap();
        let dup = p.sys_dup(fd) as usize;
        let barrier = std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for writer in 0..4u32 {
                let mut peer = ProcessContext::new(11 + i64::from(writer), p.vfs.share());
                let fd = peer.alloc_fd(p.fd_entry(dup).unwrap().clone()).unwrap();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for i in 0..128 {
                        assert_eq!(peer.write_fd(fd, &(128 * writer + i).to_le_bytes()), Ok(4));
                    }
                });
            }
        });
        let bytes = p.vfs.read_file("/", "/tmp/records").unwrap().to_vec();
        assert_eq!(p.sys_lseek(fd, 0, 1), 2048);
        assert_eq!(bytes.len(), 2048);
        let mut records: Vec<_> = bytes
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
            .collect();
        records.sort_unstable();
        assert!(records.into_iter().eq(0..512));
    }

    #[test]
    fn vectored_write_caps_total_and_publishes_fault_prefix_at_eof() {
        let capped = gather_write_prefix(
            [Ok((0, 65535)), Ok((1, 99)), Err(-EINVAL)].into_iter(),
            |_, dst| {
                dst.fill(1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(capped.len(), 65536);
        let gather = || {
            gather_write_prefix(
                [Ok((17, 1)), Ok((PAGE_SIZE - 1, 4))].into_iter(),
                |at, dst| {
                    if at == PAGE_SIZE {
                        return Err(-EFAULT);
                    }
                    dst.fill(b'x');
                    Ok(())
                },
            )
        };
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let fd = p.open_path("/tmp/vector", O_CREAT | 2).unwrap();
        p.write_fd(fd, b"a").unwrap();
        let Some(FdEntry::File { path, offset, .. }) = p.fd_entry(fd).cloned() else {
            panic!()
        };
        assert_eq!(p.publish_writev(&path, &offset, Some(0), true, gather()), 2);
        assert_eq!(offset.get(), 1);
        assert_eq!(p.publish_writev(&path, &offset, None, true, gather()), 2);
        assert_eq!(offset.get(), 5);
        assert_eq!(p.vfs.read_file("/", &path).unwrap().to_vec(), b"axxxx");
    }

    #[test]
    fn append_uses_inode_end_not_independent_open_cursors() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let a = p
            .open_path("/tmp/app", O_CREAT | 2 | O_APPEND_FLAG)
            .unwrap();
        let b = p.open_path("/tmp/app", 2 | O_APPEND_FLAG).unwrap();
        assert_eq!(p.write_fd(a, b"one"), Ok(3));
        assert_eq!(p.write_fd(b, b"two"), Ok(3));
        assert_eq!(p.write_fd(a, b""), Ok(0));
        assert_eq!(p.sys_lseek(a, 0, 1), 3);
        assert_eq!(p.sys_write(a as u64, 0, 1), -EFAULT);
        assert_eq!(p.sys_pwrite64(a, 0, 1, 0), -EFAULT);
        assert_eq!(p.sys_lseek(a, 0, 1), 3);
        assert_eq!(p.write_fd(a, b"!"), Ok(1));
        assert_eq!(p.sys_lseek(a, 0, 1), 7);
        assert_eq!(p.sys_lseek(b, 0, 1), 6);
        assert_eq!(
            p.vfs.read_file("/", "/tmp/app").unwrap().to_vec(),
            b"onetwo!"
        );
    }

    fn snapshot_local(p: &ProcessContext, fd: usize) -> &LocalSocket {
        let Some(FdEntry::Local(s)) = &p.fds[fd] else {
            panic!("missing socket")
        };
        s
    }

    #[test]
    fn snapshot_unix_pair_across_members_retains_private_description_and_half_close() {
        let mut live = ProcessContext::new(10, CowVfs::new(4096));
        let (a, b) = live.local_pair_kind(false, true, true).unwrap();
        let alias = live.sys_dup(a) as usize;
        snapshot_local(&live, a).send(b"q").unwrap();
        assert_eq!(live.sys_local_shutdown(a, 1), 0);
        let mut left = ProcessContext::new(11, live.vfs.share());
        let mut right = ProcessContext::new(12, live.vfs.share());
        left.inherit_fds(&live, false).unwrap();
        right.inherit_fds(&live, false).unwrap();
        left.close_fd(b).unwrap();
        right.close_fd(a).unwrap();
        ProcessContext::detach_snapshot_fds(&mut [&mut left, &mut right], true);
        assert!(Arc::ptr_eq(
            &snapshot_local(&left, a).link,
            &snapshot_local(&right, alias).link
        ));
        assert_eq!(left.sys_fcntl(a, 4, 0), 0);
        assert_eq!(right.sys_fcntl(alias, 3, 0) & 0x800, 0);
        assert_ne!(live.sys_fcntl(alias, 3, 0) & 0x800, 0);
        assert_eq!(snapshot_local(&right, alias).send(b"x"), Err(-EPIPE));
        let mut buf = [0];
        for p in [&right, &live] {
            assert_eq!(snapshot_local(p, b).recv(&mut buf, 0), Ok(1));
            assert_eq!(&buf, b"q");
            assert_eq!(snapshot_local(p, b).recv(&mut buf, 0), Ok(0));
        }
        assert_eq!(left.sys_local_shutdown(alias, 0), 0);
        assert_eq!(snapshot_local(&right, b).send(b"x"), Err(-EPIPE));
        assert_eq!(snapshot_local(&live, b).send(b"x"), Ok(1));
    }

    #[test]
    fn snapshot_unix_cut_peer_does_not_bind_reused_fd() {
        let mut live = ProcessContext::new(10, CowVfs::new(4096));
        let (a, b) = live.local_pair_kind(false, true, true).unwrap();
        snapshot_local(&live, b).send(b"z").unwrap();
        let mut frozen = ProcessContext::new(11, live.vfs.share());
        frozen.inherit_fds(&live, false).unwrap();
        frozen.close_fd(b).unwrap();
        let (new, other) = frozen.local_pair_kind(false, true, true).unwrap();
        assert_eq!(new, b);
        ProcessContext::detach_snapshot_fds(&mut [&mut frozen], true);
        assert_eq!(snapshot_local(&frozen, a).send(b"x"), Err(-EPIPE));
        assert_eq!(snapshot_local(&frozen, new).send(b"n"), Ok(1));
        let mut buf = [0];
        assert_eq!(snapshot_local(&frozen, other).recv(&mut buf, 0), Ok(1));
        assert_eq!(&buf, b"n");
        assert_eq!(snapshot_local(&live, b).send(b"l"), Ok(1));
        assert_eq!(snapshot_local(&frozen, a).recv(&mut buf, 0), Ok(1));
        assert_eq!(&buf, b"z");
        assert_eq!(snapshot_local(&frozen, a).recv(&mut buf, 0), Ok(0));
    }

    #[test]
    fn dup_shares_offset_and_append_and_thaw_privatizes_it() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let a = p.open_path("/tmp/d", O_CREAT | 2).unwrap();
        let b = p.sys_dup(a) as usize;
        assert_eq!(p.write_fd(a, b"xyz"), Ok(3));
        assert_eq!(p.sys_lseek(b, 0, 1), 3);
        assert_eq!(p.sys_lseek(b, 1, 0), 1);
        assert_eq!(p.sys_lseek(a, 0, 1), 1);
        // A second open() is a new description with its own offset.
        let c = p.open_path("/tmp/d", 2).unwrap();
        assert_eq!(p.sys_lseek(c, 0, 1), 0);
        // O_APPEND: F_GETFL reports it and writes go to EOF after a seek.
        let w = p.open_path("/tmp/d", 1 | O_APPEND_FLAG).unwrap();
        assert_eq!(p.sys_fcntl(w, 3, 0), 1 | O_APPEND_FLAG as i64);
        assert_eq!(p.sys_lseek(w, 0, 0), 0);
        assert_eq!(p.write_fd(w, b"ab"), Ok(2));
        assert_eq!(p.sys_lseek(w, 0, 1), 5);
        assert_eq!(p.sys_fcntl(w, 4, 0), 0);
        assert_eq!(p.sys_fcntl(w, 3, 0), 1);
        // Thaw clones get a private (but internally shared) description.
        let mut q = ProcessContext::new(11, p.vfs.share());
        q.inherit_fds(&p, false).unwrap();
        ProcessContext::sever_external_fds(&mut [&mut q]);
        assert_eq!(q.sys_lseek(a, 4, 0), 4);
        assert_eq!(q.sys_lseek(b, 0, 1), 4);
        assert_eq!(p.sys_lseek(a, 0, 1), 1);
        // Parent and child thawed together keep sharing one description.
        let mut q2 = ProcessContext::new(11, p.vfs.share());
        q2.inherit_fds(&p, false).unwrap();
        let mut q3 = ProcessContext::new(12, p.vfs.share());
        q3.inherit_fds(&q2, false).unwrap();
        ProcessContext::sever_external_fds(&mut [&mut q2, &mut q3]);
        assert_eq!(q3.sys_lseek(a, 7, 0), 7);
        assert_eq!(q2.sys_lseek(b, 0, 1), 7);
        assert_eq!(p.sys_lseek(a, 0, 1), 1);
    }

    #[test]
    fn chdir_validates_intermediate_components_before_changing_cwd() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.vfs.write_file("/", "/tmp/item", b"x").unwrap();
        assert_eq!(p.chdir_path("/tmp"), 0);
        assert_eq!(p.chdir_path("missing/.."), -2);
        assert_eq!(p.chdir_path("item/.."), -20);
        assert_eq!(p.cwd, "/tmp");
        p.vfs.symlink(b"/workspace", "/", "/tmp/link").unwrap();
        assert_eq!(p.chdir_path("link"), 0);
        assert_eq!(p.cwd, "/workspace");
    }

    #[test]
    fn open_excl_is_eexist_and_rdonly_trunc_truncates() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let fd = p.open_path("/tmp/e", O_CREAT | O_EXCL | 2).unwrap();
        p.close_fd(fd).unwrap();
        p.vfs.write_file("/", "/tmp/e", b"abc").unwrap();
        assert_eq!(p.open_path("/tmp/e", O_CREAT | O_EXCL | 2), Err(-17));
        assert_eq!(p.open_path("/tmp", O_CREAT | O_EXCL), Err(-17));
        // O_EXCL without O_CREAT is ignored for regular files.
        let fd = p.open_path("/tmp/e", O_EXCL).unwrap();
        p.close_fd(fd).unwrap();
        let fd = p.open_path("/tmp/e", O_TRUNC).unwrap();
        p.close_fd(fd).unwrap();
        assert_eq!(p.file_data("/", "/tmp/e").unwrap().len(), 0);
        assert_eq!(p.open_path("/tmp/missing", O_TRUNC), Err(-2));
    }

    #[test]
    fn openat_parent_walk_distinguishes_stale_base_from_missing_child() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.vfs.mkdir("/", "/tmp/moving").unwrap();
        p.vfs.write_file("/", "/tmp/keep", b"ok").unwrap();
        let dir = p.open_path("/tmp/moving", O_DIRECTORY_FLAG).unwrap() as i64;
        let raw = "../../../../tmp/keep";
        assert!(p.open_at_raw(dir, raw, 0, 0).is_ok());
        assert_eq!(p.open_at_raw(dir, "absent/../keep", 0, 0), Err(-2));
        p.vfs
            .rename("/", "/tmp/moving", "/tmp/moved", false)
            .unwrap();
        assert_eq!(p.open_at_raw(dir, raw, 0, 0), Err(-20));
        p.vfs
            .rename("/", "/tmp/moved", "/tmp/moving", false)
            .unwrap();
        assert!(p.open_at_raw(dir, raw, 0, 0).is_ok());
    }

    #[test]
    fn openat_parent_walk_cannot_truncate_a_cancelled_target() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.vfs.write_file("/", "/tmp/keep", b"intact").unwrap();
        let dir = p.open_path("/tmp", O_DIRECTORY_FLAG).unwrap() as i64;
        for (raw, errno) in [
            ("missing/../keep", -2),
            ("keep/../keep", -20),
            ("keep/.", -20),
            ("keep/", -20),
        ] {
            assert_eq!(p.open_at_raw(dir, raw, O_TRUNC, 0), Err(errno));
        }
        assert_eq!(&*p.vfs.read_file("/", "/tmp/keep").unwrap(), b"intact");
        let fd = p.open_at_raw(dir, "./keep", 0, 0).unwrap();
        p.close_fd(fd).unwrap();
    }

    #[test]
    fn dirfd_chmod_and_mkdir_keep_unchecked_components() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.write_file("/tmp", "keep", b"data").unwrap();
        let d = p.open_path("/tmp", O_DIRECTORY_FLAG).unwrap() as i64;
        let root = p.open_path("/", O_DIRECTORY_FLAG).unwrap() as i64;
        assert_eq!(
            p.at_path(root, String::from("proc/self/exe")).unwrap(),
            "/proc/self/exe"
        );
        let before = p.vfs.st_mode("/tmp", "keep").unwrap();
        let path = p.at_path(d, String::from("absent/../keep")).unwrap();
        assert_eq!(p.chmod_path(&path, 0), -2);
        assert_eq!(p.vfs.st_mode("/tmp", "keep").unwrap(), before);
        let path = p.at_path(d, String::from("keep/../new")).unwrap();
        assert_eq!(
            p.vfs.mkdir_mode("/", &path, 0o755).unwrap_err().to_errno(),
            -20
        );
        assert!(!p.vfs.is_dir("/tmp", "new"));
        assert_eq!(p.at_path(d, String::new()), Err(-2));
        let path = p.at_path(d, String::from("./new")).unwrap();
        p.vfs.mkdir_mode("/", &path, 0o755).unwrap();
        assert!(p.vfs.is_dir("/tmp", "new"));
    }

    #[test]
    fn renameat_rejects_invalid_prefix_on_either_side_without_mutation() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        p.vfs.write_file("/tmp", "src", b"source").unwrap();
        p.vfs.write_file("/tmp", "dst", b"target").unwrap();
        let d = p.open_path("/tmp", O_DIRECTORY_FLAG).unwrap() as i64;
        for (old, new, errno) in [("missing/../src", "dst", -2), ("src", "dst/../dst", -20)] {
            assert_eq!(p.rename_at_raw(d, old, d, new, false), errno);
            assert_eq!(&*p.vfs.read_file("/tmp", "src").unwrap(), b"source");
            assert_eq!(&*p.vfs.read_file("/tmp", "dst").unwrap(), b"target");
        }
        p.vfs.symlink(b"src", "/tmp", "link").unwrap();
        assert_eq!(p.rename_at_raw(d, "link", d, "moved", true), 0);
        assert_eq!(&*p.vfs.readlink("/tmp", "moved").unwrap(), b"src");
    }

    #[test]
    fn tmpfile_directory_walk_rejects_cancelled_non_directories() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        p.vfs.write_file("/", "/tmp/item", b"data").unwrap();
        let dir = p.open_path("/tmp", O_DIRECTORY_FLAG).unwrap() as i64;
        let flags = O_TMPFILE_BIT | O_DIRECTORY_FLAG | 2;
        assert_eq!(p.open_at_raw(dir, "item/..", flags, 0o600), Err(-20));
        assert_eq!(p.open_at_raw(dir, "absent/..", flags, 0o600), Err(-2));
        let fd = p.open_at_raw(dir, ".", flags, 0o600).unwrap();
        p.close_fd(fd).unwrap();
    }

    #[test]
    fn symlink_open_nofollow_and_at_paths() {
        let mut p = ProcessContext::new(10, CowVfs::new(1 << 20));
        let fd = p.open_path("/tmp/f", O_CREAT | 1).unwrap();
        p.close_fd(fd).unwrap();
        p.vfs.symlink(b"f", "/", "/tmp/l").unwrap();
        p.vfs.symlink(b"/tmp", "/", "/tmp/root").unwrap();
        assert!(p.open_path("/tmp/l", 0).is_ok());
        assert_eq!(p.open_path("/tmp/l", O_NOFOLLOW), Err(-40));
        assert!(p.open_path("/tmp/l", O_NOFOLLOW | O_PATH).is_ok());
        assert_eq!(p.open_path("/tmp/l/x", 0), Err(-20));
        assert!(p.open_path("/tmp/root/root/root/f", 0).is_ok());
        assert_eq!(p.lstat_link("/tmp/l"), Some(1));
        assert_eq!(p.lstat_link("/tmp/f"), None);
    }

    #[test]
    fn path_walk_through_a_file_is_enotdir_and_fixed_noreplace_is_eexist() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        let fd = p.open_path("/tmp/f", O_CREAT | 1).unwrap();
        p.close_fd(fd).unwrap();
        assert_eq!(p.open_path("/tmp/f/sub", 0), Err(-20));
        assert_eq!(p.open_path("/tmp/f", O_DIRECTORY_FLAG), Err(-20));
        assert_eq!(p.open_path("/tmp/nonexist/x", 0), Err(-2));
        assert!(p.open_path("/tmp", O_DIRECTORY_FLAG).is_ok());
        assert_eq!(p.missing_path_errno("/tmp/f/a/b"), -20);
        assert_eq!(p.missing_path_errno("/nonexistent/x"), -2);
        let a = p.sys_mmap(0, 3 * PAGE_SIZE, 3, MAP_ANONYMOUS | 2, -1, 0);
        assert!(a > 0);
        let a = a as u64;
        assert_eq!(
            p.sys_mmap(
                a + PAGE_SIZE,
                PAGE_SIZE,
                1,
                MAP_ANONYMOUS | 2 | MAP_FIXED_NOREPLACE,
                -1,
                0
            ),
            -17
        );
        let past = a + 8 * PAGE_SIZE;
        assert_eq!(
            p.sys_mmap(
                past,
                PAGE_SIZE,
                1,
                MAP_ANONYMOUS | 2 | MAP_FIXED_NOREPLACE,
                -1,
                0
            ),
            past as i64
        );
    }

    #[test]
    fn stdin_is_eof_and_open_reuses_closed_standard_descriptor() {
        let mut p = ProcessContext::new(10, CowVfs::new(4096));
        assert_eq!(p.read_fd(0, &mut [0; 1]), Ok(0));
        p.close_fd(0).unwrap();
        assert_eq!(p.open_path("/dev/null", 2), Ok(0));
    }

    #[test]
    fn malformed_memory_ranges_fail_before_walking_page_tables() {
        let mut process = ProcessContext::new(900, CowVfs::new(4096));
        assert_eq!(
            process.sys_mprotect(
                0xcbd3_47a0_d6d1_a20c,
                0x4ead_6ff0_6f49_2355,
                0x7d41_f133_fe01_e800
            ),
            -EINVAL
        );
        assert_eq!(
            process.sys_mprotect(u64::MAX & !(PAGE_SIZE - 1), PAGE_SIZE, 1),
            -ENOMEM
        );
        assert_eq!(process.sys_munmap(0, PAGE_SIZE), -EINVAL);
        assert_eq!(process.sys_munmap(uaccess::USER_MIN, u64::MAX), -EINVAL);
        assert_eq!(
            process.sys_mmap(0, u64::MAX, 3, MAP_ANONYMOUS, -1, 0),
            -ENOMEM
        );
        assert_eq!(process.sys_mmap(0, PAGE_SIZE, 7, MAP_ANONYMOUS, -1, 0), -13);
        assert_eq!(
            process.sys_mmap(0, PAGE_SIZE, 3, 0x10 | MAP_ANONYMOUS, -1, 0),
            -EINVAL
        );
        assert_eq!(
            process.sys_mmap(uaccess::USER_MIN, PAGE_SIZE, 3, MAP_ANONYMOUS, -1, 1),
            -EINVAL
        );
        assert_eq!(process.sys_arch_prctl(ARCH_SET_FS, u64::MAX), -1);
        assert_eq!(process.sys_brk(u64::MAX), USER_BRK_BASE as i64);
        process.fault_in_range(0, usize::MAX);
    }

    #[test]
    fn local_seqpacket_bounds_records_and_exec_lifetime() {
        let mut parent = ProcessContext::new(800, CowVfs::new(4096));
        let (a, b) = parent.local_pair(true).unwrap();
        parent.fd_cloexec[b] = false;
        let mut child = ProcessContext::new(801, CowVfs::new(4096));
        child
            .inherit_fds(&parent, true)
            .expect("exec fd copy is forced");
        assert!(child.fds[a].is_none());
        parent.close_fd(b).unwrap();
        assert_eq!(parent.write_fd(a, &[0; PACKET_MAX + 1]), Err(-90));
        for _ in 0..PACKET_SLOTS {
            parent.write_fd(a, b"hello").unwrap();
        }
        assert_eq!(parent.write_fd(a, b"full"), Err(-EAGAIN));
        let mut buf = [0; 2];
        assert_eq!(child.read_fd(b, &mut buf), Ok(2));
        assert_eq!(&buf, b"he");
        child.write_fd(b, b"reply").unwrap();
        child.close_fd(b).unwrap();
        assert_eq!(parent.read_fd(a, &mut buf), Ok(2));
        assert_eq!(&buf, b"re");
        assert_eq!(parent.read_fd(a, &mut buf), Ok(0));
        assert_eq!(parent.write_fd(a, b"closed"), Err(-EPIPE));
    }

    #[test]
    fn pipe_nonblocking_and_poll_report_data_hangup_and_bad_fds() {
        let mut process = ProcessContext::new(800, CowVfs::new(4096));
        let (reader, writer) = process.create_pipe().unwrap();
        assert_eq!(process.poll_revents(reader as i32, 1), 0);
        assert_eq!(process.read_fd(reader, &mut [0]), Err(-EAGAIN));
        process.set_pipe_nonblocking(reader, true).unwrap();
        let mut buffer = [0; 8];
        assert_eq!(process.read_fd(reader, &mut buffer), Err(-EAGAIN));
        assert_eq!(process.read_fd(reader, &mut []), Ok(0));
        process.write_fd(writer, b"ready").unwrap();
        assert_eq!(process.poll_revents(reader as i32, 1), 1);
        assert_eq!(process.poll_revents(reader as i32, 4), 0);
        process.close_fd(writer).unwrap();
        assert_eq!(process.poll_revents(reader as i32, 1), 0x11);
        assert_eq!(process.read_fd(reader, &mut buffer), Ok(5));
        assert_eq!(process.read_fd(reader, &mut buffer), Ok(0));
        assert_eq!(process.poll_revents(reader as i32, 0), 0x10);
        assert_eq!(process.poll_revents(-1, 1), 0);
        assert_eq!(process.poll_revents(63, 1), 0x20);
        assert_eq!(process.sys_poll(0, 0), 0);
        assert_eq!(process.sys_poll(0, MAX_FDS as u64 + 1), -EINVAL);
        assert_eq!(process.sys_ioctl(63, 0x5421, 0), -EBADF);
    }

    #[test]
    fn pipe_poll_sees_every_published_change_and_faulting_read_keeps_bytes() {
        let mut p = ProcessContext::new(805, CowVfs::new(4096));
        let (r, w) = p.create_pipe().unwrap();
        let w2 = p.sys_dup(w) as usize;
        assert_eq!(p.poll_revents(w as i32, 4), 4);
        p.write_fd(w2, &alloc::vec![1u8; PIPE_CAP]).unwrap();
        assert_eq!(p.poll_revents(r as i32, 1), 1, "write by a dup is visible");
        assert_eq!(p.poll_revents(w as i32, 4), 0, "full pipe: no POLLOUT");
        // A faulting read consumes nothing and keeps POLLIN.
        assert_eq!(p.sys_read(r as u64, 0, 16), -EFAULT);
        assert_eq!(p.poll_revents(r as i32, 1), 1);
        assert_eq!(p.read_fd(r, &mut [0; 16]), Ok(16));
        assert_eq!(p.poll_revents(w as i32, 4), 4, "room again after a read");
        p.close_fd(w).unwrap();
        assert_eq!(p.poll_revents(r as i32, 1), 1, "a writer left");
        p.close_fd(w2).unwrap();
        assert_eq!(p.poll_revents(r as i32, 1), 0x11);
    }

    #[test]
    fn ltp_conformance_fd_errnos_match_linux() {
        // scripts/run-qemu-ltp.sh cases fcntl01, pipe01, epoll01, futex_wait01.
        let mut p = ProcessContext::new(810, CowVfs::new(4096));
        let (r, w) = p.create_pipe().unwrap();
        assert_eq!(p.sys_fcntl(r, 0x7fff, 0), -EINVAL);
        assert_eq!(p.sys_fcntl(r, 1032, 0), PIPE_CAP as i64);
        assert_eq!(p.sys_fcntl(w, 1032, 0), PIPE_CAP as i64);
        assert_eq!(p.sys_fcntl(r, 6, 0), -EFAULT); // Linux copies the flock first
        assert_eq!(p.sys_lseek(r, 0, 0), -ESPIPE);
        assert_eq!(p.sys_lseek(w, 0, 1), -ESPIPE);
        assert_eq!(p.sys_pipe2(0, 0x4), -EINVAL);
        assert_eq!(p.sys_epoll_create1(1), -EINVAL);
        let ep = p.sys_epoll_create1(O_CLOEXEC);
        assert!(ep >= 0 && p.fd_cloexec[ep as usize]);
        let ep2 = p.sys_epoll_create1(0);
        assert!(ep2 >= 0 && !p.fd_cloexec[ep2 as usize]);
        assert_eq!(p.sys_futex(0x1001, 0x80, 0), -EINVAL);
    }

    #[test]
    fn pipe_writer_gets_epipe_after_last_reader_incl_dup_and_fork() {
        let mut parent = ProcessContext::new(702, CowVfs::new(4096));
        let (rfd, wfd) = parent.create_pipe().unwrap();
        let dup = parent.sys_dup(rfd) as usize;
        let mut child = ProcessContext::new(703, parent.vfs.fork());
        child.inherit_fds(&parent, false).unwrap();
        assert_eq!(parent.close_fd(rfd), Ok(()));
        assert_eq!(parent.close_fd(dup), Ok(()));
        // The child's inherited read ends keep the pipe open.
        assert_eq!(parent.write_fd(wfd, b"hi"), Ok(2));
        assert_eq!(parent.poll_revents(wfd as i32, 4), 4);
        child.close_all_fds();
        assert_eq!(parent.write_fd(wfd, b"hi"), Err(-EPIPE));
        assert_ne!(parent.poll_revents(wfd as i32, 4) & 8, 0);
    }

    #[test]
    fn pipe_is_bounded_at_linux_capacity() {
        let mut p = ProcessContext::new(704, CowVfs::new(4096));
        let (_r, w) = p.create_pipe().unwrap();
        let big = alloc::vec![7u8; PIPE_CAP + 100];
        assert_eq!(p.write_fd(w, &big), Ok(PIPE_CAP));
        assert_eq!(p.write_fd(w, b"x"), Err(-EAGAIN));
        assert_eq!(p.poll_revents(w as i32, 4), 0);
    }

    #[test]
    fn descriptor_dup_and_exec_respect_cloexec_and_pipe_writers() {
        let mut parent = ProcessContext::new(700, CowVfs::new(4096));
        let (_, wfd) = parent.create_pipe().unwrap();
        let cloexec = parent.sys_fcntl(wfd, 1030, 10) as usize;
        assert_eq!(cloexec, 10);
        assert_eq!(parent.sys_fcntl(cloexec, 1, 0), 1);
        assert_eq!(parent.sys_dup2(cloexec, 1), 1);
        assert_eq!(parent.sys_fcntl(1, 1, 0), 0);
        let pipe = match parent.fds[wfd].as_ref().unwrap() {
            FdEntry::PipeWrite(pipe) => Arc::clone(pipe),
            _ => unreachable!(),
        };
        assert_eq!(pipe.lock().writers, 3);
        let mut child = ProcessContext::new(701, parent.vfs.fork());
        child
            .inherit_fds(&parent, true)
            .expect("exec fd copy is forced");
        assert!(child.fds[cloexec].is_none());
        assert!(child.fds[1].is_some());
        assert_eq!(pipe.lock().writers, 5);
        child.close_all_fds();
        assert_eq!(pipe.lock().writers, 3);
        parent.close_all_fds();
        assert_eq!(pipe.lock().writers, 0);
    }

    #[test]
    fn direct_paths_observe_published_writes() {
        let mut p = ProcessContext::new(1, CowVfs::new(1 << 20));
        let fd = p.open_path("/workspace/out", O_CREAT | 2).unwrap();
        p.write_fd(fd, &[7; 70_000]).unwrap();
        // lseek(SEEK_END) and read via a second fd see published bytes.
        assert_eq!(p.sys_lseek(fd, 0, 2), 70_000);
        let fd2 = p.open_path("/workspace/out", 0).unwrap();
        let mut b = [0u8; 4];
        assert_eq!(p.read_fd(fd2, &mut b).unwrap(), 4);
        assert_eq!(b, [7; 4]);

        assert_eq!(
            p.vfs.read_file("/", "/workspace/out").unwrap().len(),
            70_000
        );
    }

    #[test]
    fn shared_user_read_serializes_copy_with_fork_write_and_seek() {
        let mut p = ProcessContext::new(10, CowVfs::new(16384));
        let fd = p.open_path("/tmp/mixed", O_CREAT | 2).unwrap();
        let dup = p.sys_dup(fd) as usize;
        p.write_fd(fd, b"abc").unwrap();
        p.sys_lseek(fd, 0, 0);
        let mut peer = ProcessContext::new(11, p.vfs.share());
        peer.inherit_fds(&p, false).unwrap();
        let FdEntry::File { path, offset, .. } = p.fd_entry(dup).unwrap() else {
            panic!("expected file")
        };
        let gate = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            s.spawn(|| {
                gate.wait();
                assert_eq!(peer.write_fd(fd, b"X"), Ok(1));
                assert_eq!(peer.sys_lseek(fd, 1, 1), 3);
            });
            assert_eq!(
                p.read_current_file(path, offset, 1, |data, at, n| {
                    // The producer cannot publish a write or seek in the window
                    // between data selection and offset commit, even via fork.
                    let locked = offset.0.write_lock.try_lock().is_none();
                    gate.wait();
                    assert!(locked);
                    assert_eq!(&data.chunk(at)[..n], b"a");
                    Ok(())
                }),
                Ok(1)
            );
        });
        assert_eq!(p.sys_lseek(dup, 0, 1), 3);
        assert_eq!(p.vfs.read_file("/", "/tmp/mixed").unwrap().to_vec(), b"aXc");
    }

    #[test]
    fn failed_regular_read_does_not_consume_file_offset() {
        let mut p = ProcessContext::new(1, CowVfs::new(131072));
        let fd = p.open_path("/workspace/input", O_CREAT | 2).unwrap();
        p.write_fd(fd, &[1; 8192]).unwrap();
        assert_eq!(p.sys_lseek(fd, 0, 0), 0);
        assert_eq!(p.sys_read(fd as u64, 0, 65536), -EFAULT);
        assert_eq!(p.sys_lseek(fd, 0, 1), 0);
    }

    #[test]
    fn process_fd_file_and_pipe_roundtrip() {
        let vfs = CowVfs::new(64 * 1024);
        let mut proc = ProcessContext::new(1, vfs);

        // File create + write + seek + read + close
        let fd = proc.open_path("notes.txt", O_CREAT | 2).unwrap();
        assert_eq!(proc.write_fd(fd, b"hello vfs").unwrap(), 9);
        assert_eq!(proc.sys_lseek(fd, 0, 0), 0);
        let mut buf = [0u8; 16];
        let n = proc.read_fd(fd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello vfs");
        proc.close_fd(fd).unwrap();

        // Pipe write + read + close
        let (rfd, wfd) = proc.create_pipe().unwrap();
        assert_eq!(proc.write_fd(wfd, b"pipe-msg").unwrap(), 8);
        let n2 = proc.read_fd(rfd, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"pipe-msg");
        proc.close_fd(wfd).unwrap();
        proc.close_fd(rfd).unwrap();
    }

    #[test]
    fn wait_status_encodes_exit_codes_and_signals() {
        assert_eq!(linux_wait_status(7), 7 << 8);
        assert_eq!(linux_wait_status(SIGNALED | 15), 15);
        assert!(default_terminates(15) && !default_terminates(17) && !default_terminates(20));
    }
}

/// Encode the Linux x86_64 `struct statx` (256 bytes) every `sys_statx` path
/// copies out. Offsets are checked against glibc in `layout_tests.rs`.
fn statx_buf(mode: u16, nlink: u32, ino: u64, size: u64, dev_minor: u32) -> [u8; 256] {
    let mut stx = [0u8; 256];
    stx[0..4].copy_from_slice(&0x7ffu32.to_le_bytes()); // stx_mask = STATX_BASIC_STATS
    stx[16..20].copy_from_slice(&nlink.to_le_bytes());
    stx[28..30].copy_from_slice(&mode.to_le_bytes());
    stx[32..40].copy_from_slice(&ino.to_le_bytes());
    stx[40..48].copy_from_slice(&size.to_le_bytes());
    stx[140..144].copy_from_slice(&dev_minor.to_le_bytes());
    stx
}
