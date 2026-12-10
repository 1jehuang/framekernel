//! Named AF_UNIX sockets (`socket(AF_UNIX, ...)` + `bind`/`listen`/
//! `accept`/`connect`/`sendto`) over the socketpair core ([`LocalSocket`]).
//!
//! A connected socket is an ordinary [`LocalSocket`] pair, so read/write,
//! sendmsg/recvmsg (SCM_RIGHTS), poll and epoll work unchanged. Unconnected
//! sockets carry a shared [`UnixMeta`] (bound name, listener queue) that
//! `dup`/`fork` share, and connection/shutdown state lives in the shared
//! [`Link`], so every copy of a descriptor sees a later `connect`.
//!
//! A path name is an `S_IFSOCK` inode in the caller's VFS namespace naming a
//! socket id, so `stat`/`unlink`/rename work and `connect` resolves through
//! the namespace (a path outside it cannot reach the socket). As on Linux the
//! inode outlives the socket until unlinked. Abstract names (a leading NUL)
//! are keyed by their bytes. Both live in one registry of weak references,
//! released when the socket closes.
//!
//! Abstract names are scoped to the caller's namespace (`task.ns`): the
//! registry key is [`abstract_key`]`(ns, name)`, so one tenant can neither
//! bind over, connect to, nor probe another tenant's abstract names.
//!
//! Known gaps: Stream receivers see no sender
//! address (Linux reports the peer's name there too).

use super::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Stage user data before taking the receiver lock. Move it into the queue
/// only after usercopy, socket lookup, and all reservations have succeeded.
fn send_named_datagram(
    inbox: alloc::sync::Weak<Inbox>,
    sender: &UnixMeta,
    len: usize,
    copy: impl FnOnce(&mut [u8]) -> Result<(), i64>,
) -> Result<usize, i64> {
    if len > PACKET_MAX {
        return Err(-90);
    }
    let mut data = Vec::new();
    data.try_reserve_exact(len).map_err(|_| -ENOMEM)?;
    data.resize(len, 0);
    copy(&mut data)?;
    let peer = inbox.upgrade().ok_or(-ECONNREFUSED)?;
    let mut q = peer.lock();
    if q.len() >= PACKET_SLOTS {
        return Err(-EAGAIN);
    }
    let from = sender
        .name
        .lock()
        .as_ref()
        .map(|name| {
            let mut buf = Vec::new();
            buf.try_reserve_exact(name.len()).map_err(|_| -ENOMEM)?;
            buf.extend_from_slice(name);
            Ok::<_, i64>(buf)
        })
        .transpose()?;
    q.try_reserve(1).map_err(|_| -ENOMEM)?;
    q.push_back(Packet::new(data, from));
    Ok(len)
}

const AF_UNIX: u16 = 1;
const SUN_PATH_MAX: usize = 108;
const EADDRINUSE: i64 = 98;
const ENOENT: i64 = 2;
const ECONNREFUSED: i64 = 111;
const EISCONN: i64 = 106;
const ENOTCONN: i64 = 107;
const EOPNOTSUPP: i64 = 95;
const EPROTOTYPE: i64 = 91;

/// Pending connections of a listening socket: server ends plus the
/// connecting socket's name.
pub(super) struct Listener {
    /// Keyed: a connect or accept wakes pollers of the listener.
    pending: pipe_wake::PipeCell<VecDeque<(LocalSocket, Option<Vec<u8>>)>>,
    backlog: AtomicU64,
}

/// A registered name: the owning socket (alive while any descriptor of it
/// is) and, for a datagram socket, its receive queue.
struct Entry {
    owner: alloc::sync::Weak<UnixMeta>,
    dgram: alloc::sync::Weak<Inbox>,
    /// Namespace (tenant) of the socket that registered the name.
    ns: u64,
}

/// The registered entry under `key` visible to a caller in namespace `ns`.
///
/// P1.3: a thawed tree's VFS is a fork of the frozen one, so it can hold a
/// path-socket inode naming a listener that is still alive in the source
/// namespace. Only a same-namespace registration answers; anything else is
/// "nobody listens" (ECONNREFUSED), like a stale inode. So `connect`,
/// `sendto` and therefore SCM_RIGHTS never cross tenants
/// (`prove_names_only_reach_same_ns`).
fn entry_for<'a>(names: &'a BTreeMap<Vec<u8>, Entry>, key: &[u8], ns: u64) -> Option<&'a Entry> {
    visible_to(names.get(key), ns)
}

/// The namespace gate of [`entry_for`].
fn visible_to(e: Option<&Entry>, ns: u64) -> Option<&Entry> {
    e.filter(|e| e.ns == ns)
}

/// What `connect`/`sendto` found under a name.
enum Bound {
    Listener(Option<Arc<Listener>>),
    Dgram(alloc::sync::Weak<Inbox>),
}

static NAMES: SpinLock<BTreeMap<Vec<u8>, Entry>> = SpinLock::new(BTreeMap::new());
static AUTOBIND: AtomicU64 = AtomicU64::new(0);
/// Socket inode ids (registry key `[1, id...]`, disjoint from abstract keys).
static INODE_IDS: AtomicU64 = AtomicU64::new(1);

// Registry keys: Verus-proved injective and disjoint at any name length.
pub(crate) use crate::unix_keys::{abstract_key, inode_key};

/// State shared by every descriptor of one named-capable AF_UNIX socket.
pub(super) struct UnixMeta {
    /// 1 = SOCK_STREAM, 2 = SOCK_DGRAM, 5 = SOCK_SEQPACKET.
    ty: u8,
    /// `sun_path` bytes as bound (abstract names start with NUL).
    name: SpinLock<Option<Vec<u8>>>,
    peer_name: SpinLock<Option<Vec<u8>>>,
    listener: SpinLock<Option<Arc<Listener>>>,
    /// Registry key this socket holds (released on last close).
    key: SpinLock<Option<Vec<u8>>>,
}

impl UnixMeta {
    fn new(ty: u8) -> Arc<Self> {
        Arc::new(Self {
            ty,
            name: SpinLock::new(None),
            peer_name: SpinLock::new(None),
            listener: SpinLock::new(None),
            key: SpinLock::new(None),
        })
    }

    /// The listener of a listening socket, if any.
    pub(super) fn listening(&self) -> Option<Arc<Listener>> {
        self.listener.lock().clone()
    }

    pub(super) fn is_dgram(&self) -> bool {
        self.ty == 2
    }

    /// The bound `sun_path` bytes, if any.
    pub(super) fn bound_name(&self) -> Option<Vec<u8>> {
        self.name.lock().clone()
    }
}

impl Drop for UnixMeta {
    fn drop(&mut self) {
        if let Some(k) = self.key.lock().take() {
            let mut names = NAMES.lock();
            if names
                .get(&k)
                .is_some_and(|e| core::ptr::eq(e.owner.as_ptr(), self))
            {
                names.remove(&k);
            }
        }
    }
}

impl Listener {
    pub(super) fn has_pending(&self) -> bool {
        !self.pending.lock().is_empty()
    }

    /// Wait key of the pending-connection queue.
    pub(super) fn key(&self) -> usize {
        self.pending.key()
    }
}

/// A parsed `sockaddr_un` name.
enum SunName {
    /// Abstract: the registry key is the bytes themselves.
    Abstract(Vec<u8>),
    /// A filesystem path (as given, without the NUL).
    Path(String),
}

/// Parse a `sockaddr_un`: returns (name, `sun_path` bytes as given).
/// An empty name (`addrlen == 2`) is `None` (autobind).
fn parse_name(raw: &[u8]) -> Result<Option<(SunName, Vec<u8>)>, i64> {
    if raw.len() < 2 || u16::from_le_bytes([raw[0], raw[1]]) != AF_UNIX {
        return Err(-EINVAL);
    }
    let path = &raw[2..];
    if path.is_empty() {
        return Ok(None);
    }
    if path[0] == 0 {
        return Ok(Some((SunName::Abstract(path.to_vec()), path.to_vec())));
    }
    let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    let p = core::str::from_utf8(&path[..end]).map_err(|_| -EINVAL)?;
    if p.is_empty() {
        return Err(-EINVAL);
    }
    Ok(Some((SunName::Path(String::from(p)), path[..end].to_vec())))
}

/// Encode a `sockaddr_un` for `name` (unnamed: the family only).
fn encode_name(name: Option<&[u8]>) -> Vec<u8> {
    let mut v = Vec::from(AF_UNIX.to_le_bytes());
    if let Some(n) = name {
        v.extend_from_slice(n);
        if n.first() != Some(&0) {
            v.push(0);
        }
    }
    v
}

impl ProcessContext {
    /// The AF_UNIX metadata of `fd`, when it is a socket from `socket(2)`.
    pub(super) fn unix_meta(&self, fd: u64) -> Option<(LocalSocket, Arc<UnixMeta>)> {
        match self.fds.get(fd as usize) {
            Some(Some(FdEntry::Local(s))) => s.unix.clone().map(|m| (s.clone(), m)),
            _ => None,
        }
    }

    pub(super) fn sys_unix_socket(&mut self, ty: u64) -> i64 {
        const SOCK_NONBLOCK: u64 = 0x800;
        if ty & !(SOCK_NONBLOCK | O_CLOEXEC | 0xf) != 0 {
            return -EINVAL;
        }
        let kind = (ty & 0xf) as u8;
        if !matches!(kind, 1 | 2 | 5) {
            return -94; // ESOCKTNOSUPPORT
        }
        let Ok(kobj) = super::KOBJS.charge(1) else {
            return -super::ENFILE;
        };
        let link = Link::new(alloc::sync::Weak::new());
        link.lock().kobj = Some(kobj);
        let sock = LocalSocket {
            portable_private: false,
            pair_identity: None,
            inbox: Arc::new(pipe_wake::PipeCell::new(VecDeque::new())),
            link,
            stream: kind == 1,
            nonblocking: Arc::new(AtomicBool::new(ty & SOCK_NONBLOCK != 0)),
            unix: Some(UnixMeta::new(kind)),
        };
        match self.alloc_fd(FdEntry::Local(sock)) {
            Ok(fd) => {
                self.set_cloexec(fd, ty & O_CLOEXEC != 0);
                fd as i64
            }
            Err(e) => e,
        }
    }

    fn read_sun(&self, addr: u64, len: u64) -> Result<Vec<u8>, i64> {
        if len < 2 || len > (2 + SUN_PATH_MAX) as u64 {
            return Err(-EINVAL);
        }
        let mut raw = alloc::vec![0u8; len as usize];
        self.copy_in(addr, &mut raw)?;
        Ok(raw)
    }

    fn unix_register(
        &self,
        sock: &LocalSocket,
        m: &Arc<UnixMeta>,
        key: Vec<u8>,
        name: Vec<u8>,
    ) -> i64 {
        let mut cur = m.name.lock();
        if cur.is_some() {
            return -EINVAL;
        }
        let mut names = NAMES.lock();
        if names.get(&key).is_some_and(|e| e.owner.strong_count() != 0) {
            return -EADDRINUSE;
        }
        let entry = Entry {
            owner: Arc::downgrade(m),
            dgram: Arc::downgrade(&sock.inbox),
            ns: self.task.ns,
        };
        names.insert(key.clone(), entry);
        *cur = Some(name);
        *m.key.lock() = Some(key);
        0
    }

    pub(super) fn sys_unix_bind(&mut self, fd: u64, addr: u64, len: u64) -> i64 {
        let Some((sock, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        let raw = match self.read_sun(addr, len) {
            Ok(r) => r,
            Err(e) => return e,
        };
        if m.name.lock().is_some() {
            return -EINVAL;
        }
        let (key, name) = match parse_name(&raw) {
            Ok(Some((SunName::Abstract(k), n))) => (abstract_key(self.task.ns, &k), n),
            Ok(Some((SunName::Path(p), n))) => {
                // Linux creates the inode first: an existing name (even a
                // stale socket) is EADDRINUSE until unlinked.
                let id = INODE_IDS.fetch_add(1, Ordering::Relaxed);
                match self.vfs.mksock(&self.cwd, &p, id) {
                    Ok(()) => (inode_key(id), n),
                    Err(crate::vfs::VfsError::AlreadyExists) => return -EADDRINUSE,
                    Err(e) => return e.to_errno(),
                }
            }
            Ok(None) => {
                let n = AUTOBIND.fetch_add(1, Ordering::Relaxed);
                let mut v = alloc::vec![0u8];
                v.extend_from_slice(alloc::format!("{:05x}", n & 0xfffff).as_bytes());
                (abstract_key(self.task.ns, &v), v)
            }
            Err(e) => return e,
        };
        self.unix_register(&sock, &m, key, name)
    }

    pub(super) fn sys_unix_listen(&mut self, fd: u64, backlog: u64) -> i64 {
        let Some((_, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        if m.ty == 2 {
            return -EOPNOTSUPP;
        }
        if m.peer_name.lock().is_some() {
            return -EINVAL;
        }
        let backlog = (backlog as i32).clamp(1, 4096) as u64;
        let mut l = m.listener.lock();
        if let Some(l) = l.as_ref() {
            l.backlog.store(backlog, Ordering::Relaxed);
            return 0;
        }
        let new = Arc::new(Listener {
            pending: pipe_wake::PipeCell::new(VecDeque::new()),
            backlog: AtomicU64::new(backlog),
        });
        *l = Some(new);
        0
    }

    pub(super) fn sys_unix_accept(&mut self, fd: u64, addr: u64, len_ptr: u64, flags: u64) -> i64 {
        const SOCK_NONBLOCK: u64 = 0x800;
        if flags & !(SOCK_NONBLOCK | O_CLOEXEC) != 0 {
            return -EINVAL;
        }
        let Some((_, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        let Some(l) = m.listening() else {
            return -EINVAL;
        };
        if addr != 0 && !uaccess::is_valid_user_range(len_ptr, 4) {
            return -EFAULT;
        }
        let Some((mut s, peer_name)) = l.pending.lock().pop_front() else {
            return -EAGAIN;
        };
        s.nonblocking = Arc::new(AtomicBool::new(flags & SOCK_NONBLOCK != 0));
        let nfd = match self.alloc_fd(FdEntry::Local(s)) {
            Ok(n) => n,
            Err(e) => return e,
        };
        self.set_cloexec(nfd, flags & O_CLOEXEC != 0);
        if addr != 0 {
            if let Err(e) = self.put_sun(addr, len_ptr, peer_name.as_deref()) {
                let _ = self.close_fd(nfd);
                return e;
            }
        }
        nfd as i64
    }

    /// Report a received record's source like Linux `move_addr_to_user`:
    /// the name truncated to `*len_ptr`, then the full length stored. An
    /// unnamed sender has length 0.
    pub(super) fn put_sender(
        &self,
        addr: u64,
        len_ptr: u64,
        name: Option<&[u8]>,
    ) -> Result<(), i64> {
        let mut lb = [0u8; 4];
        self.copy_in(len_ptr, &mut lb)?;
        self.put_sender_avail(addr, len_ptr, i32::from_le_bytes(lb), name)
    }

    /// `put_sender` with the caller's already-fetched `*len_ptr` (`avail`).
    pub(super) fn put_sender_avail(
        &self,
        addr: u64,
        len_ptr: u64,
        avail: i32,
        name: Option<&[u8]>,
    ) -> Result<(), i64> {
        let raw = name.map(|n| encode_name(Some(n))).unwrap_or_default();
        if avail < 0 {
            return Err(-EINVAL);
        }
        let n = (avail as usize).min(raw.len());
        if n != 0 {
            self.copy_out(addr, &raw[..n])?;
        }
        self.copy_out(len_ptr, &(raw.len() as u32).to_le_bytes())
    }

    fn put_sun(&self, addr: u64, len_ptr: u64, name: Option<&[u8]>) -> Result<(), i64> {
        let mut lb = [0u8; 4];
        self.copy_in(len_ptr, &mut lb)?;
        let avail = i32::from_le_bytes(lb);
        if avail < 0 {
            return Err(-EINVAL);
        }
        let raw = encode_name(name);
        let n = (avail as usize).min(raw.len());
        if n != 0 {
            self.copy_out(addr, &raw[..n])?;
        }
        self.copy_out(len_ptr, &(raw.len() as i32).to_le_bytes())
    }

    fn unix_lookup(&self, addr: u64, len: u64, ty: u8) -> Result<(Vec<u8>, Bound), i64> {
        let raw = self.read_sun(addr, len)?;
        let (key, name) = match parse_name(&raw)?.ok_or(-EINVAL)? {
            (SunName::Abstract(k), n) => (abstract_key(self.task.ns, &k), n),
            (SunName::Path(p), n) => match self.vfs.socket_id(&self.cwd, &p) {
                Ok(Some(id)) => (inode_key(id), n),
                // Linux: connecting to a non-socket inode is ECONNREFUSED.
                Ok(None) => return Err(-ECONNREFUSED),
                Err(e) => return Err(e.to_errno()),
            },
        };
        let (owner, dgram) = {
            let names = NAMES.lock();
            match entry_for(&names, &key, self.task.ns)
                .and_then(|e| Some((e.owner.upgrade()?, e.dgram.clone())))
            {
                Some(found) => found,
                // A stale inode or a missing abstract name: nobody listens.
                None => return Err(-ECONNREFUSED),
            }
        };
        if owner.ty != ty {
            // Linux: a path socket of another type is EPROTOTYPE, while the
            // abstract namespace is keyed by type, so nothing listens.
            return Err(if key.first() == Some(&2) {
                // abstract_key tag
                -ECONNREFUSED
            } else {
                -EPROTOTYPE
            });
        }
        let b = if ty == 2 {
            Bound::Dgram(dgram)
        } else {
            Bound::Listener(owner.listening())
        };
        Ok((name, b))
    }

    pub(super) fn sys_unix_connect(&mut self, fd: u64, addr: u64, len: u64) -> i64 {
        let Some((sock, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        if m.listening().is_some() {
            return -EINVAL;
        }
        if m.ty != 2 && sock.peer().strong_count() != 0 {
            return -EISCONN;
        }
        let (name, bound) = match self.unix_lookup(addr, len, m.ty) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match bound {
            Bound::Dgram(inbox) => {
                if inbox.strong_count() == 0 {
                    return -ECONNREFUSED;
                }
                sock.link.lock().peer = inbox;
            }
            Bound::Listener(l) => {
                let Some(l) = l else {
                    return -ECONNREFUSED;
                };
                let mut q = l.pending.lock();
                if q.len() as u64 >= l.backlog.load(Ordering::Relaxed) {
                    return -EAGAIN;
                }
                let server_meta = UnixMeta::new(m.ty);
                *server_meta.name.lock() = Some(name.clone());
                *server_meta.peer_name.lock() = m.name.lock().clone();
                let server_inbox: Arc<Inbox> = Arc::new(pipe_wake::PipeCell::new(VecDeque::new()));
                let (mut client_link, mut server_link) =
                    Link::pair_raw(Arc::downgrade(&server_inbox), Arc::downgrade(&sock.inbox));
                // Every descriptor copy shares `link`, so all of them connect.
                // The client keeps its own charge; the pending server end is
                // charged now (bounded by the listener backlog).
                {
                    let mut cl = sock.link.lock();
                    client_link.kobj = cl.kobj.take();
                    *cl = client_link;
                }
                server_link.kobj = Some(super::KOBJS.charge_forced(1));
                let server = LocalSocket {
                    portable_private: false,
                    pair_identity: None,
                    inbox: server_inbox,
                    link: Arc::new(SpinLock::new(server_link)),
                    stream: sock.stream,
                    nonblocking: Arc::new(AtomicBool::new(false)),
                    unix: Some(server_meta),
                };
                q.push_back((server, m.name.lock().clone()));
            }
        }
        *m.peer_name.lock() = Some(name);
        0
    }

    pub(super) fn sys_unix_getname(&mut self, fd: u64, addr: u64, len_ptr: u64, peer: bool) -> i64 {
        let Some((sock, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        if peer && (sock.peer().strong_count() == 0 || m.peer_name.lock().is_none()) {
            if m.ty == 2 || sock.peer().strong_count() == 0 {
                return -ENOTCONN;
            }
        }
        let name = if peer {
            m.peer_name.lock().clone()
        } else {
            m.name.lock().clone()
        };
        if addr == 0 {
            return -EFAULT;
        }
        self.put_sun(addr, len_ptr, name.as_deref())
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }

    /// `sendto` with a destination on an AF_UNIX datagram socket.
    pub(super) fn sys_unix_sendto_addr(
        &mut self,
        fd: u64,
        buf: u64,
        len: u64,
        addr: u64,
        alen: u64,
    ) -> i64 {
        let Some((sock, m)) = self.unix_meta(fd) else {
            return -EBADF;
        };
        if m.ty != 2 {
            return if sock.peer().strong_count() != 0 {
                -EISCONN
            } else {
                -EOPNOTSUPP
            };
        }
        let inbox = match self.unix_lookup(addr, alen, 2) {
            Ok((_, Bound::Dgram(i))) => i,
            Ok(_) => return -EPROTOTYPE,
            Err(e) => return e,
        };
        send_named_datagram(inbox, &m, len as usize, |data| self.copy_in(buf, data))
            .map(|n| n as i64)
            .unwrap_or_else(|e| e)
    }
}

impl ProcessContext {
    /// `shutdown(2)` on an AF_UNIX socket. The state is in the shared
    /// [`Link`], so it applies to every descriptor copy, and the peer sees
    /// EOF after SHUT_WR (and EPIPE writing after our SHUT_RD), as on Linux.
    /// Like Linux, an unconnected socket is not an error.
    pub(super) fn sys_local_shutdown(&mut self, fd: usize, how: u64) -> i64 {
        let Some(Some(FdEntry::Local(sock))) = self.fds.get(fd) else {
            return -EBADF;
        };
        if how > 2 {
            return -EINVAL;
        }
        // Linux's unix_shutdown never reports ENOTCONN.
        let l = sock.link.lock();
        if how != 1 {
            l.rx_eof.store(true, Ordering::Release);
        }
        if how != 0 {
            l.tx_eof.store(true, Ordering::Release);
        }
        // Both ends' readiness changed (keyed poll waiters, `pipe_wake`).
        pipe_wake::note(sock.inbox.key());
        if let Some(p) = l.peer.upgrade() {
            pipe_wake::note(p.key());
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{abstract_key, inode_key};

    #[test]
    fn named_datagram_publishes_only_complete_payload() {
        use super::*;
        let inbox = Arc::new(Inbox::new(VecDeque::new()));
        let sender = UnixMeta::new(2);
        *sender.name.lock() = Some(b"sender".to_vec());
        let send = |copy: fn(&mut [u8]) -> Result<(), i64>| {
            send_named_datagram(Arc::downgrade(&inbox), &sender, 3, copy)
        };
        assert_eq!(
            send(|b| {
                b[0] = 1;
                Err(-EFAULT)
            }),
            Err(-EFAULT)
        );
        assert!(inbox.lock().is_empty());
        for _ in 0..PACKET_SLOTS {
            assert_eq!(
                send(|b| {
                    b.copy_from_slice(b"abc");
                    Ok(())
                }),
                Ok(3)
            );
        }
        assert_eq!(send(|_| Ok(())), Err(-EAGAIN));
        let mut q = inbox.lock();
        assert_eq!(q.len(), PACKET_SLOTS);
        for p in q.drain(..) {
            assert_eq!(p.data, b"abc");
            assert_eq!(p.from.as_deref(), Some(b"sender".as_slice()));
        }
    }

    #[test]
    fn abstract_names_are_per_namespace() {
        assert_ne!(abstract_key(0, b"\0jcode"), abstract_key(1, b"\0jcode"));
        assert_eq!(abstract_key(3, b"\0x"), abstract_key(3, b"\0x"));
        // A crafted name cannot collide with another namespace's key.
        assert_ne!(abstract_key(0, b"\0\x01"), abstract_key(1, b"\0"));
        assert_ne!(abstract_key(0, b"\0a")[0], inode_key(0)[0]);
    }

    /// P1.3: a path-socket inode inherited by a thawed tree (forked VFS)
    /// names a listener of the source namespace; it must look unbound
    /// there, while the owning namespace still connects.
    #[test]
    fn path_socket_names_do_not_cross_namespaces() {
        use super::{BTreeMap, Entry, entry_for};
        let mut names = BTreeMap::new();
        let e = |ns| Entry {
            owner: alloc::sync::Weak::new(),
            dgram: alloc::sync::Weak::new(),
            ns,
        };
        names.insert(inode_key(5), e(0));
        names.insert(abstract_key(3, b"\0x"), e(3));
        assert!(entry_for(&names, &inode_key(5), 0).is_some());
        assert!(entry_for(&names, &inode_key(5), 3).is_none());
        assert!(entry_for(&names, &abstract_key(3, b"\0x"), 3).is_some());
        assert!(entry_for(&names, &abstract_key(3, b"\0x"), 0).is_none());
        assert!(entry_for(&names, &inode_key(6), 0).is_none());
    }
}

/// P1.3: abstract AF_UNIX names are not addressable across namespaces.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::{abstract_key, inode_key};

    /// Proof (P1.3, SCM_RIGHTS reach): every `connect`/`sendto` peer comes
    /// from production [`super::entry_for`], whose gate is
    /// [`super::visible_to`]: for any registered entry (any owner namespace)
    /// or none, and any caller namespace, an entry is returned exactly when
    /// it was registered in the caller's namespace. So no AF_UNIX link, and no SCM_RIGHTS
    /// descriptor riding on it, ever joins two tenants.
    #[kani::proof]
    fn prove_names_only_reach_same_ns() {
        use super::{Entry, visible_to};
        let found: Option<Entry> = if kani::any() {
            Some(Entry {
                owner: alloc::sync::Weak::new(),
                dgram: alloc::sync::Weak::new(),
                ns: kani::any(),
            })
        } else {
            None
        };
        let me: u64 = kani::any();
        let owner_ns = found.as_ref().map(|e| e.ns);
        match visible_to(found.as_ref(), me) {
            Some(e) => assert!(e.ns == me && owner_ns == Some(me)),
            None => assert!(owner_ns != Some(me)),
        }
    }

    /// Proof: [`abstract_key`] (the production registry key used by bind,
    /// autobind, connect and sendto) is injective in `(ns, name)`, so two
    /// namespaces never share an abstract name, and it is disjoint from
    /// every path-socket [`inode_key`].
    #[kani::proof]
    #[kani::unwind(16)]
    fn prove_abstract_unix_names_namespace_scoped() {
        let (ns1, ns2, id): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        let a: [u8; 3] = kani::any();
        let b: [u8; 3] = kani::any();
        let (la, lb): (usize, usize) = (kani::any(), kani::any());
        kani::assume(la <= 3 && lb <= 3);
        let (na, nb) = (&a[..la], &b[..lb]);
        if abstract_key(ns1, na) == abstract_key(ns2, nb) {
            assert!(ns1 == ns2 && na == nb);
        }
        assert_ne!(abstract_key(ns1, na), inode_key(id));
    }

    /// Proof: [`super::parse_name`] never panics on any `sockaddr_un` of up
    /// to 5 bytes, accepts only AF_UNIX, and its copies stay within the
    /// user's `sun_path` (bounded allocation). Path names contain no NUL
    /// and are a prefix of `sun_path`; abstract names are all of it.
    #[kani::proof]
    #[kani::unwind(7)]
    fn prove_parse_sockaddr_un_total_and_bounded() {
        use super::{AF_UNIX, SunName, parse_name};
        let buf: [u8; 5] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 5);
        let raw = &buf[..len];
        match parse_name(raw) {
            Err(e) => assert_eq!(e, -super::EINVAL),
            Ok(r) => {
                assert!(len >= 2 && u16::from_le_bytes([buf[0], buf[1]]) == AF_UNIX);
                let path = &raw[2..];
                match r {
                    None => assert!(path.is_empty()),
                    Some((SunName::Abstract(n), b)) => {
                        assert!(n == path && b == path && path[0] == 0)
                    }
                    Some((SunName::Path(p), b)) => {
                        assert!(!b.is_empty() && b.len() <= path.len());
                        assert!(p.as_bytes() == &b[..] && path.starts_with(&b));
                        assert!(!b.contains(&0));
                    }
                }
            }
        }
    }
}

impl ProcessContext {
    /// `setsockopt` on an AF_UNIX socket: only `SOL_SOCKET` exists (unix
    /// sockets have no protocol-level `setsockopt`, so Linux answers
    /// `EOPNOTSUPP`); the generic options are accepted with no effect.
    pub(super) fn sys_local_setsockopt(
        &mut self,
        level: u64,
        name: u64,
        val: u64,
        len: u64,
    ) -> i64 {
        if level as u32 != 1 {
            return -EOPNOTSUPP;
        }
        let len = len as u32 as i32;
        if len < 4 {
            return -EINVAL;
        }
        let need = match name {
            // SO_LINGER (struct linger), SO_RCVTIMEO/SO_SNDTIMEO (timeval).
            13 => 8,
            20 | 21 => 16,
            // SO_REUSEADDR, SO_KEEPALIVE, SO_SNDBUF, SO_RCVBUF, SO_BROADCAST,
            // SO_OOBINLINE, SO_PASSCRED, SO_REUSEPORT, SO_PRIORITY.
            2 | 6 | 7 | 8 | 9 | 10 | 12 | 15 | 16 => 4,
            _ => return -92,
        };
        if len < need {
            return -EINVAL;
        }
        let mut b = [0u8; 16];
        match self.copy_in(val, &mut b[..need as usize]) {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// `getsockopt` on an AF_UNIX socket (see [`Self::sys_local_setsockopt`]).
    pub(super) fn sys_local_getsockopt(
        &mut self,
        fd: usize,
        level: u64,
        name: u64,
        val: u64,
        len_ptr: u64,
    ) -> i64 {
        if level as u32 != 1 {
            return -EOPNOTSUPP;
        }
        let stream = match self.fds.get(fd) {
            Some(Some(FdEntry::Local(s))) => s.stream,
            _ => return -EBADF,
        };
        let mut lb = [0u8; 4];
        if let Err(e) = self.copy_in(len_ptr, &mut lb) {
            return e;
        }
        let avail = i32::from_le_bytes(lb);
        if avail < 0 {
            return -EINVAL;
        }
        let v: i32 = match name {
            3 => {
                if stream {
                    1
                } else {
                    2
                }
            } // SO_TYPE
            4 | 6 | 9 | 10 | 12 | 15 | 16 | 2 => 0,
            7 | 8 => 212_992, // SO_SNDBUF/SO_RCVBUF
            38 => 0,          // SO_PROTOCOL
            39 => 1,          // SO_DOMAIN
            _ => return -92,
        };
        let n = (avail as usize).min(4);
        if n != 0 {
            if let Err(e) = self.copy_out(val, &v.to_le_bytes()[..n]) {
                return e;
            }
        }
        self.copy_out(len_ptr, &(n as i32).to_le_bytes())
            .map(|()| 0)
            .unwrap_or_else(|e| e)
    }
}
