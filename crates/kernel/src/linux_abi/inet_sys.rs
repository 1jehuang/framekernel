//! AF_INET socket syscalls: the Linux ABI glue over [`crate::inet`].
//!
//! Every descriptor holds an [`InetFile`]; `dup`/`fork` share it and the
//! last close releases the socket in its originating network namespace.
//! Lock order: the socket's lock, then the stack's. The stack calls are
//! non-blocking; blocking callers get `-EAGAIN` and the syscall gate in
//! `handle_syscall_inner` parks them until the next I/O wakeup.

use super::*;
use crate::inet::{self, Kind, Sock, Stack};

static STACK: SpinLock<Option<Stack>> = SpinLock::new(None);

// Reserve before changing the length so allocation failure never publishes a partial buffer.
fn grow_payload(data: &mut Vec<u8>, additional: usize) -> Result<(), i64> {
    data.try_reserve(additional).map_err(|_| -ENOMEM)?;
    data.resize(data.len() + additional, 0);
    Ok(())
}

fn payload(len: usize) -> Result<Vec<u8>, i64> {
    let mut data = Vec::new();
    grow_payload(&mut data, len)?;
    Ok(data)
}

/// A namespace outlives any process while a duplicated descriptor owns it.
/// Allocate the actual socket stack lazily, only when the namespace uses IP.
pub(super) struct Namespace {
    policy: inet::EgressPolicy,
    stack: SpinLock<Option<Stack>>,
}

#[cfg(test)]
impl Namespace {
    pub(super) fn policy(&self) -> &inet::EgressPolicy {
        &self.policy
    }
}

pub(super) type InetNamespace = Arc<Namespace>;

pub(super) fn new_namespace() -> InetNamespace {
    namespace_with_egress(inet::EgressPolicy::default())
}

pub(super) fn namespace_with_egress(policy: inet::EgressPolicy) -> InetNamespace {
    Arc::new(Namespace {
        policy,
        stack: SpinLock::new(None),
    })
}

fn with_stack<R>(ns: &InetNamespace, f: impl FnOnce(&mut Stack) -> R) -> R {
    super::pipe_wake::note(tasks::NET_KEY);
    with_stack_quiet(ns, f)
}

// Lock order: descriptor, global NIC, namespace. No code may take a
// descriptor or another namespace lock while holding either stack lock.
fn with_stack_quiet<R>(ns: &InetNamespace, f: impl FnOnce(&mut Stack) -> R) -> R {
    let now_ms = tasks::now_ns() / 1_000_000;
    let mut g = STACK.lock();
    let mut local = ns.stack.lock();
    g.get_or_insert_with(|| Stack::with_policy(now_ms, inet::EgressPolicy::default()))
        .with_loopback(
            local.get_or_insert_with(|| Stack::with_policy(now_ms, ns.policy.clone())),
            |st| {
                st.poll(now_ms);
                f(st)
            },
        )
}

/// Hand the external NIC (with its DHCP lease) to the socket stack:
/// non-loopback destinations then route through it.
pub(crate) fn attach_external(
    nic: inet::ExtNic,
    mac: [u8; 6],
    cfg: crate::smol_net::Ipv4Config,
    dns: Option<[u8; 4]>,
) {
    STACK
        .lock()
        .get_or_insert_with(|| {
            Stack::with_policy(tasks::now_ns() / 1_000_000, inet::EgressPolicy::default())
        })
        .attach_ext(nic, mac, cfg);
    *EXT_DNS.lock() = dns;
}

/// The DHCP lease's DNS server, for provisioning a tenant `/etc/resolv.conf`
/// (Linux leaves this to the DHCP client in userspace).
static EXT_DNS: SpinLock<Option<[u8; 4]>> = SpinLock::new(None);

pub(crate) fn external_dns() -> Option<[u8; 4]> {
    *EXT_DNS.lock()
}

/// NIC polling period while sockets wait on the external interface and the
/// NIC has no live completion interrupt (ENA today, or MSI setup failed).
const NIC_POLL_NS: u64 = 1_000_000;

/// A deadline for I/O waits while external sockets exist. With a live NIC
/// MSI (`hal::trap::net_irq_live`), frames wake the idle CPU and the only
/// timed wakeup is smoltcp's own next timer (`poll_at`). Otherwise frames
/// raise no wakeup, so the waiter retries (and polls the NIC) every
/// millisecond. A contended stack lock always falls back to the 1 ms poll.
pub(super) fn nic_poll_deadline() -> Option<u64> {
    let Some(mut g) = STACK.try_lock() else {
        NIC_POLL_ARMS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return Some(tasks::now_ns() + NIC_POLL_NS);
    };
    let st = g.as_mut()?;
    if !st.ext_active() {
        return None;
    }
    if hal::trap::net_irq_live() {
        let floor = tasks::now_ns() + NIC_POLL_NS;
        return st
            .ext_poll_at_ms()
            .map(|ms| ms.saturating_mul(1_000_000).max(floor));
    }
    NIC_POLL_ARMS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Some(tasks::now_ns() + NIC_POLL_NS)
}

/// Fallback 1 ms NIC poll deadlines handed to I/O waiters (0 while the NIC
/// is interrupt-driven and the stack lock is uncontended).
static NIC_POLL_ARMS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub(crate) fn nic_poll_arms() -> u64 {
    NIC_POLL_ARMS.load(core::sync::atomic::Ordering::Relaxed)
}

/// One open AF_INET socket (shared by its duplicated descriptors).
pub(crate) struct InetFile {
    ns: InetNamespace,
    pub(crate) sock: SpinLock<Sock>,
    /// Bytes of the current blocking stream send already queued: the call
    /// restarts until all of it is sent (Linux blocks the whole `send`).
    wr_done: SpinLock<usize>,
    /// Its `fs.file-max` charge.
    _kobj: crate::quota::KObj,
}

impl InetFile {
    fn new(ns: InetNamespace, s: Sock, kobj: crate::quota::KObj) -> Arc<Self> {
        Arc::new(Self {
            ns,
            sock: SpinLock::new(s),
            wr_done: SpinLock::new(0),
            _kobj: kobj,
        })
    }
}

/// A signal interrupts a blocking send: the bytes already sent, which
/// Linux returns instead of `EINTR` (0 if none).
pub(super) fn take_partial_send(f: &InetFile) -> usize {
    core::mem::take(&mut *f.wr_done.lock())
}

impl Drop for InetFile {
    fn drop(&mut self) {
        let mut s = self.sock.lock();
        with_stack(&self.ns, |st| st.close(&mut s));
    }
}

impl core::fmt::Debug for InetFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("InetFile")
    }
}

const ENOTSOCK: i64 = -88;
const ENOPROTOOPT: i64 = -92;
const EPROTONOSUPPORT: i64 = -93;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOCK_CLOEXEC: u64 = 0o2000000;
const MSG_PEEK: u64 = 2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_WAITALL: u64 = 0x100;
const MSG_NOSIGNAL: u64 = 0x4000;
const MSG_MORE: u64 = 0x8000;

/// poll/epoll readiness of an AF_INET descriptor.
pub(super) fn revents(f: &InetFile, events: u16) -> u16 {
    let s = f.sock.lock();
    let r = with_stack_quiet(&f.ns, |st| st.readiness(&s));
    r & (events | inet::POLLERR | inet::POLLHUP)
}

/// Whether `fd` of the current process is an AF_INET socket or a pipe write
/// end (the blocking syscall gate only routes `write` through itself for
/// these).
pub(super) fn is_blocking_write_fd(fd: u64) -> bool {
    cur_proc().lock().as_ref().is_some_and(|p| {
        matches!(
            p.fds.get(fd as usize),
            Some(Some(FdEntry::Socket(_) | FdEntry::PipeWrite(_)))
        )
    })
}

/// Whether a blocking call on this socket should wait rather than fail.
pub(super) fn blocks(f: &InetFile) -> bool {
    !f.sock.lock().nonblocking
}

impl ProcessContext {
    fn inet_file(&self, fd: usize) -> Result<Arc<InetFile>, i64> {
        match self.fds.get(fd) {
            Some(Some(FdEntry::Socket(f))) => Ok(f.clone()),
            Some(Some(FdEntry::Reset)) => Err(-ECONNRESET),
            Some(Some(_)) => Err(ENOTSOCK),
            _ => Err(-EBADF),
        }
    }

    fn read_sockaddr(&self, ptr: u64, len: u64) -> Result<smoltcp::wire::IpEndpoint, i64> {
        if len as i32 <= 0 || len > 128 {
            return Err(-EINVAL);
        }
        let mut raw = [0u8; 16];
        let addr = &mut raw[..(len as usize).min(16)];
        self.copy_in(ptr, addr)?;
        inet::parse_sockaddr(addr)
    }

    /// Store an address into a user `(sockaddr *, socklen_t *)` pair,
    /// truncating to the caller's buffer and reporting the full length.
    fn write_sockaddr(
        &self,
        ptr: u64,
        len_ptr: u64,
        ep: smoltcp::wire::IpEndpoint,
    ) -> Result<(), i64> {
        if ptr == 0 {
            return Ok(());
        }
        let mut lb = [0u8; 4];
        self.copy_in(len_ptr, &mut lb)?;
        let avail = i32::from_le_bytes(lb);
        if avail < 0 {
            return Err(-EINVAL);
        }
        let raw = inet::encode_sockaddr(ep);
        let n = (avail as usize).min(raw.len());
        if n != 0 {
            self.copy_out(ptr, &raw[..n])?;
        }
        self.copy_out(len_ptr, &16i32.to_le_bytes())
    }

    pub(super) fn sys_socket(&mut self, domain: u64, ty: u64, proto: u64) -> i64 {
        if domain != 2 {
            return -97; // EAFNOSUPPORT
        }
        if ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC | 0xf) != 0 {
            return -EINVAL;
        }
        let kind = match (ty & 0xf, proto) {
            (1, 0 | 6) => Kind::Stream,
            (2, 0 | 17) => Kind::Dgram,
            (1 | 2, _) => return EPROTONOSUPPORT,
            _ => return -94, // ESOCKTNOSUPPORT
        };
        let Ok(kobj) = super::KOBJS.charge(1) else {
            return -super::ENFILE;
        };
        let mut s = Sock::new(kind);
        s.nonblocking = ty & SOCK_NONBLOCK != 0;
        let f = InetFile::new(self.inet_ns.clone(), s, kobj);
        match self.alloc_fd(FdEntry::Socket(f)) {
            Ok(fd) => {
                self.set_cloexec(fd, ty & SOCK_CLOEXEC != 0);
                fd as i64
            }
            Err(e) => e,
        }
    }

    pub(super) fn sys_bind(&mut self, fd: usize, addr: u64, len: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let ep = match self.read_sockaddr(addr, len) {
            Ok(ep) => ep,
            Err(e) => return e,
        };
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.bind(&mut s, ep))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    pub(super) fn sys_listen(&mut self, fd: usize, backlog: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut s = f.sock.lock();
        if s.kind != Kind::Stream {
            return -EOPNOTSUPP;
        }
        with_stack(&f.ns, |st| st.listen(&mut s, backlog as i32))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    pub(super) fn sys_accept4(&mut self, fd: usize, addr: u64, len_ptr: u64, flags: u64) -> i64 {
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return -EINVAL;
        }
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if addr != 0 && !uaccess::is_valid_user_range(len_ptr, 4) {
            return -EFAULT;
        }
        // Charged before dequeuing, so ENFILE leaves the connection queued.
        let Ok(kobj) = super::KOBJS.charge(1) else {
            return -super::ENFILE;
        };
        let (mut c, peer) = {
            let mut s = f.sock.lock();
            if s.kind != Kind::Stream {
                return -EOPNOTSUPP;
            }
            match with_stack(&f.ns, |st| st.accept(&mut s)) {
                Ok(r) => r,
                Err(e) => return e,
            }
        };
        c.nonblocking = flags & SOCK_NONBLOCK != 0;
        let nf = InetFile::new(f.ns.clone(), c, kobj);
        let nfd = match self.alloc_fd(FdEntry::Socket(nf)) {
            Ok(n) => n,
            Err(e) => return e, // dropping `nf` closes the connection
        };
        self.set_cloexec(nfd, flags & SOCK_CLOEXEC != 0);
        if let Err(e) = self.write_sockaddr(addr, len_ptr, peer) {
            let _ = self.close_fd(nfd);
            return e;
        }
        nfd as i64
    }

    pub(super) fn sys_connect(&mut self, fd: usize, addr: u64, len: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let ep = match self.read_sockaddr(addr, len) {
            Ok(ep) => ep,
            Err(e) => return e,
        };
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.connect(&mut s, ep))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// Send `data` (already copied in); `-EAGAIN` makes blocking callers wait.
    /// A blocking stream send restarts until every byte is queued.
    pub(super) fn inet_send(
        &mut self,
        f: &InetFile,
        data: &[u8],
        dst: Option<smoltcp::wire::IpEndpoint>,
        dontwait: bool,
    ) -> Result<usize, i64> {
        let mut s = f.sock.lock();
        if s.kind == Kind::Dgram || s.nonblocking || dontwait {
            return with_stack(&f.ns, |st| st.send(&mut s, data, dst));
        }
        // Linux ignores the destination on a connected stream socket.
        let mut done = f.wr_done.lock();
        let start = (*done).min(data.len());
        match with_stack(&f.ns, |st| st.send(&mut s, &data[start..], None)) {
            Ok(n) if start + n < data.len() => {
                *done = start + n;
                Err(inet::EAGAIN)
            }
            Ok(n) => {
                *done = 0;
                Ok(start + n)
            }
            Err(inet::EAGAIN) => Err(inet::EAGAIN),
            Err(_) if start > 0 => {
                *done = 0;
                Ok(start)
            }
            Err(e) => Err(e),
        }
    }

    pub(super) fn sys_inet_sendto(
        &mut self,
        fd: usize,
        buf: u64,
        len: u64,
        flags: u64,
        addr: u64,
        alen: u64,
    ) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE) != 0 {
            return -EOPNOTSUPP;
        }
        let dst = if addr != 0 {
            match self.read_sockaddr(addr, alen) {
                Ok(ep) => Some(ep),
                Err(e) => return e,
            }
        } else {
            None
        };
        let n = (len as usize).min(1 << 20);
        let mut kbuf = match payload(n) {
            Ok(data) => data,
            Err(e) => return e,
        };
        if let Err(e) = self.copy_in(buf, &mut kbuf) {
            return e;
        }
        self.inet_send(&f, &kbuf, dst, flags & MSG_DONTWAIT != 0)
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
    }

    /// Receive into `buf`; returns (copied, sender, full datagram length).
    pub(super) fn inet_recv(
        &mut self,
        f: &InetFile,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<(usize, Option<smoltcp::wire::IpEndpoint>, usize), i64> {
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.recv(&mut s, buf, peek))
    }

    pub(super) fn sys_inet_recvfrom(
        &mut self,
        fd: usize,
        buf: u64,
        len: u64,
        flags: u64,
        addr: u64,
        len_ptr: u64,
    ) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if flags & !(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL) != 0 {
            return -EOPNOTSUPP;
        }
        if len != 0 && !uaccess::is_valid_user_range(buf, len.min(1 << 20) as usize) {
            return -EFAULT;
        }
        let mut kbuf = match payload((len as usize).min(1 << 20)) {
            Ok(data) => data,
            Err(e) => return e,
        };
        let (n, from, full) = match self.inet_recv(&f, &mut kbuf, flags & MSG_PEEK != 0) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if n != 0 {
            if let Err(e) = self.copy_out(buf, &kbuf[..n]) {
                return e;
            }
        }
        if let Some(from) = from {
            if let Err(e) = self.write_sockaddr(addr, len_ptr, from) {
                return e;
            }
        }
        if flags & MSG_TRUNC != 0 {
            full as i64
        } else {
            n as i64
        }
    }

    /// sendmsg(2): gather `msg_iov` and send it as one write or datagram.
    pub(super) fn sys_inet_sendmsg(&mut self, fd: usize, msg_ptr: u64, flags: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if flags & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE) != 0 {
            return -EOPNOTSUPP;
        }
        let mut hdr = [0u8; 56];
        if let Err(e) = self.copy_in(msg_ptr, &mut hdr) {
            return e;
        }
        let word = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
        let (name, namelen, iov, iovlen) = (word(0), word(8) as u32 as u64, word(16), word(24));
        let dst = if name != 0 && namelen != 0 {
            match self.read_sockaddr(name, namelen) {
                Ok(ep) => Some(ep),
                Err(e) => return e,
            }
        } else {
            None
        };
        let iovs = match self.import_iovecs(iov, iovlen, -EMSGSIZE_) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let mut data = Vec::new();
        for (base, len) in iovs {
            let take = (len as usize).min((1 << 20) - data.len());
            let start = data.len();
            if let Err(e) = grow_payload(&mut data, take) {
                return e;
            }
            if let Err(e) = self.copy_in(base, &mut data[start..]) {
                return e;
            }
        }
        self.inet_send(&f, &data, dst, flags & MSG_DONTWAIT != 0)
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
    }

    /// recvmsg(2): scatter into `msg_iov`, fill `msg_name`; no ancillary data.
    pub(super) fn sys_inet_recvmsg(&mut self, fd: usize, msg_ptr: u64, flags: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        if flags & !(MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT | MSG_WAITALL) != 0 {
            return -EOPNOTSUPP;
        }
        let mut hdr = [0u8; 56];
        if let Err(e) = self.copy_in(msg_ptr, &mut hdr) {
            return e;
        }
        let word = |o: usize| u64::from_le_bytes(hdr[o..o + 8].try_into().unwrap());
        let (name, iov, iovlen) = (word(0), word(16), word(24));
        let iovs = match self.import_iovecs(iov, iovlen, -EMSGSIZE_) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let total = iovs.iter().map(|&(_, l)| l).sum::<u64>().min(1 << 20) as usize;
        for &(base, len) in &iovs {
            if len != 0 && !uaccess::is_valid_user_range(base, len as usize) {
                return -EFAULT;
            }
        }
        let mut kbuf = match payload(total) {
            Ok(data) => data,
            Err(e) => return e,
        };
        let (n, from, full) = match self.inet_recv(&f, &mut kbuf, flags & MSG_PEEK != 0) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let mut off = 0;
        for (base, len) in iovs {
            if off == n {
                break;
            }
            let take = (len as usize).min(n - off);
            if let Err(e) = self.copy_out(base, &kbuf[off..off + take]) {
                return e;
            }
            off += take;
        }
        let mut out_flags = 0u32;
        if full > n {
            out_flags |= MSG_TRUNC as u32;
        }
        let mut namelen = 0u32;
        if name != 0 {
            if let Some(ep) = from {
                let avail = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
                let raw = inet::encode_sockaddr(ep);
                let k = avail.min(16);
                if k != 0 {
                    if let Err(e) = self.copy_out(name, &raw[..k]) {
                        return e;
                    }
                }
                namelen = 16;
            }
        }
        let wr = self
            .copy_out(msg_ptr + 8, &namelen.to_le_bytes())
            .and_then(|()| self.copy_out(msg_ptr + 40, &0u64.to_le_bytes()))
            .and_then(|()| self.copy_out(msg_ptr + 48, &out_flags.to_le_bytes()));
        if let Err(e) = wr {
            return e;
        }
        if flags & MSG_TRUNC != 0 {
            full as i64
        } else {
            n as i64
        }
    }

    pub(super) fn sys_shutdown(&mut self, fd: usize, how: u64) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.shutdown(&mut s, how as i32))
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    pub(super) fn sys_getname(&mut self, fd: usize, addr: u64, len_ptr: u64, peer: bool) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let ep = {
            let s = f.sock.lock();
            with_stack(&f.ns, |st| {
                if peer {
                    st.peer_addr(&s)
                } else {
                    Ok(st.local_addr(&s))
                }
            })
        };
        match ep {
            Ok(ep) if addr != 0 => self
                .write_sockaddr(addr, len_ptr, ep)
                .map(|()| 0)
                .unwrap_or_else(|e| e),
            Ok(_) => -EFAULT,
            Err(e) => e,
        }
    }

    pub(super) fn sys_setsockopt(
        &mut self,
        fd: usize,
        level: u64,
        name: u64,
        val: u64,
        len: u64,
    ) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let int = |me: &Self| -> Result<i32, i64> {
            if (len as i32) < 4 {
                return Err(-EINVAL);
            }
            let mut b = [0u8; 4];
            me.copy_in(val, &mut b)?;
            Ok(i32::from_le_bytes(b))
        };
        let mut s = f.sock.lock();
        match (level, name) {
            // SOL_SOCKET / SO_REUSEADDR
            (1, 2) => match int(self) {
                Ok(v) => {
                    s.reuseaddr = v != 0;
                    0
                }
                Err(e) => e,
            },
            // SO_KEEPALIVE, SO_SNDBUF, SO_RCVBUF, SO_BROADCAST, SO_REUSEPORT,
            // SO_LINGER, SO_RCVTIMEO, SO_SNDTIMEO: accepted, no effect yet.
            (1, 6 | 7 | 8 | 9 | 13 | 15 | 20 | 21) => int(self).map(|_| 0).unwrap_or_else(|e| e),
            // IPPROTO_TCP / TCP_NODELAY
            (6, 1) if s.kind == Kind::Stream => match int(self) {
                Ok(v) => {
                    with_stack(&f.ns, |st| st.set_nodelay(&mut s, v != 0));
                    0
                }
                Err(e) => e,
            },
            // TCP_KEEPIDLE/KEEPINTVL/KEEPCNT, IP_TOS: accepted, no effect.
            // IP_RECVERR (glibc's DNS stub needs it): accepted; no ICMP
            // errors reach the error queue yet.
            (6, 4 | 5 | 6) | (0, 1 | 11) => int(self).map(|_| 0).unwrap_or_else(|e| e),
            _ => ENOPROTOOPT,
        }
    }

    pub(super) fn sys_getsockopt(
        &mut self,
        fd: usize,
        level: u64,
        name: u64,
        val: u64,
        len_ptr: u64,
    ) -> i64 {
        let f = match self.inet_file(fd) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let mut lb = [0u8; 4];
        if let Err(e) = self.copy_in(len_ptr, &mut lb) {
            return e;
        }
        let avail = i32::from_le_bytes(lb);
        if avail < 0 {
            return -EINVAL;
        }
        let v: i32 = {
            let mut s = f.sock.lock();
            match (level, name) {
                (1, 2) => s.reuseaddr as i32,
                (1, 3) => {
                    if s.kind == Kind::Stream {
                        1
                    } else {
                        2
                    }
                } // SO_TYPE
                (1, 4) => (-with_stack(&f.ns, |st| st.take_error(&mut s))) as i32, // SO_ERROR
                (1, 7 | 8) => 212_992, // SO_SNDBUF/RCVBUF
                (1, 9 | 15) => 0,
                (1, 30) => s.is_listening() as i32, // SO_ACCEPTCONN
                (1, 38) => {
                    if s.kind == Kind::Stream {
                        6
                    } else {
                        17
                    }
                } // SO_PROTOCOL
                (1, 39) => 2,                       // SO_DOMAIN
                (6, 1) if s.kind == Kind::Stream => s.nodelay as i32,
                _ => return ENOPROTOOPT,
            }
        };
        let raw = v.to_le_bytes();
        let n = (avail as usize).min(4);
        if n != 0 {
            if let Err(e) = self.copy_out(val, &raw[..n]) {
                return e;
            }
        }
        self.copy_out(len_ptr, &(n as i32).to_le_bytes())
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }
}

const EMSGSIZE_: i64 = 90;

#[cfg(test)]
mod netns_tests {
    use super::*;
    use smoltcp::wire::{IpAddress, IpEndpoint};

    fn root(pid: i64) -> ProcessContext {
        ProcessContext::new(pid, crate::vfs::CowVfs::new(4096))
    }
    fn endpoint(port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), port)
    }
    fn socket(p: &mut ProcessContext, kind: u64) -> usize {
        usize::try_from(p.sys_socket(2, kind, 0)).unwrap()
    }
    // Supply parsed endpoints: no fake user address or host usercopy hook.
    fn bind(p: &ProcessContext, fd: usize, ep: IpEndpoint) -> Result<(), i64> {
        let f = p.inet_file(fd)?;
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.bind(&mut s, ep))
    }
    fn connect(p: &ProcessContext, fd: usize, ep: IpEndpoint) -> Result<(), i64> {
        let f = p.inet_file(fd)?;
        let mut s = f.sock.lock();
        with_stack(&f.ns, |st| st.connect(&mut s, ep))
    }

    #[test]
    fn udp_overlapping_ports_and_release_are_namespace_local() {
        let (mut a, mut b) = (root(101), root(202));
        let origin = Arc::downgrade(&a.inet_ns);
        let ep = endpoint(22867);
        let (ar, br) = (socket(&mut a, 2), socket(&mut b, 2));
        bind(&a, ar, ep).unwrap();
        bind(&b, br, ep).unwrap();
        let tx = socket(&mut a, 2);
        let f = a.inet_file(tx).unwrap();
        assert_eq!(a.inet_send(&f, b"A", Some(ep), false), Ok(1));
        drop(f);
        let mut buf = [0];
        let bfd = b.inet_file(br).unwrap();
        assert_eq!(b.inet_recv(&bfd, &mut buf, false), Err(inet::EAGAIN));
        let afd = a.inet_file(ar).unwrap();
        assert_eq!(a.inet_recv(&afd, &mut buf, false).unwrap().0, 1);
        assert_eq!(buf, *b"A");
        drop(afd);
        a.close_fd(ar).unwrap();
        let fresh = socket(&mut a, 2);
        bind(&a, fresh, ep).unwrap();
        drop(a);
        assert!(origin.upgrade().is_none());
        let other = socket(&mut b, 2);
        assert_eq!(bind(&b, other, ep), Err(inet::EADDRINUSE));
        let tx = b.inet_file(other).unwrap();
        assert_eq!(b.inet_send(&tx, b"B", Some(ep), false), Ok(1));
        assert_eq!(b.inet_recv(&bfd, &mut buf, false).unwrap().0, 1);
        assert_eq!(buf, *b"B");
    }

    #[test]
    fn refused_payload_growth_preserves_prefix() {
        let mut data = payload(2).unwrap();
        assert_eq!(data, [0, 0]);
        data[1] = 42;
        assert_eq!(grow_payload(&mut data, usize::MAX), Err(-ENOMEM));
        assert_eq!(data, [0, 42]);
        grow_payload(&mut data, 1).unwrap();
        assert_eq!(data, [0, 42, 0]);
    }

    #[test]
    fn tcp_accept_uses_listener_namespace() {
        let (mut a, mut b) = (root(11), root(22));
        let ep = endpoint(22868);
        let (al, bl) = (socket(&mut a, 1), socket(&mut b, 1));
        bind(&a, al, ep).unwrap();
        bind(&b, bl, ep).unwrap();
        assert_eq!(a.sys_listen(al, 1), 0);
        assert_eq!(b.sys_listen(bl, 1), 0);
        let client = socket(&mut a, 1);
        connect(&a, client, ep).unwrap();
        assert_eq!(b.sys_accept4(bl, 0, 0, 0), inet::EAGAIN);
        let accepted = usize::try_from(a.sys_accept4(al, 0, 0, 0)).unwrap();
        let peer = a.inet_file(accepted).unwrap();
        assert!(Arc::ptr_eq(&peer.ns, &a.inet_ns));
        let tx = a.inet_file(client).unwrap();
        assert_eq!(a.inet_send(&tx, b"a", None, false), Ok(1));
        let mut buf = [0];
        assert_eq!(a.inet_recv(&peer, &mut buf, false).unwrap().0, 1);
        assert_eq!(buf, *b"a");
    }
}
