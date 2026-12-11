//! AF_INET sockets over smoltcp.
//!
//! [`Stack`] owns one smoltcp [`Interface`] on a loopback device (127.0.0.1/8)
//! and every TCP/UDP socket in it. [`Sock`] is the per-descriptor state a
//! file descriptor holds; all operations take the stack explicitly so the
//! syscall layer decides locking and blocking. Every operation is
//! nonblocking: a would-block result is `-EAGAIN` (or `-EINPROGRESS` for a
//! nonblocking connect), and the caller retries after a wakeup.
//!
//! Errors are negative Linux errnos so they flow straight to userspace.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Loopback, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};

const EACCES: i64 = -13;
pub const EPIPE: i64 = -32;
pub const EAGAIN: i64 = -11;
pub const EINVAL: i64 = -22;
pub const EDESTADDRREQ: i64 = -89;
pub const EMSGSIZE: i64 = -90;
pub const EOPNOTSUPP: i64 = -95;
pub const EAFNOSUPPORT: i64 = -97;
pub const EADDRINUSE: i64 = -98;
pub const EADDRNOTAVAIL: i64 = -99;
pub const ENETUNREACH: i64 = -101;
pub const ECONNRESET: i64 = -104;
pub const EISCONN: i64 = -106;
pub const ENOTCONN: i64 = -107;
pub const ECONNREFUSED: i64 = -111;
pub const EALREADY: i64 = -114;
pub const EINPROGRESS: i64 = -115;

const AF_INET: u16 = 2;
const TCP_BUF: usize = 64 * 1024;
const UDP_SLOTS: usize = 32;
const UDP_BUF: usize = 64 * 1024;
/// Largest UDP payload over IPv4.
const UDP_MAX: usize = 65507;
const EPHEMERAL: core::ops::RangeInclusive<u16> = 32768..=60999;
const MAX_BACKLOG: usize = 64;

/// `SOCK_STREAM` (TCP) or `SOCK_DGRAM` (UDP).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Stream,
    Dgram,
}

/// Immutable destination grants. The default permits only local routes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EgressPolicy {
    #[cfg(test)]
    unrestricted: bool,
    endpoints: BTreeSet<(i32, [u8; 4], u16)>,
}

impl EgressPolicy {
    /// Exact (Linux IP protocol number, IPv4 octets, host-order port) grants.
    pub fn only(grants: impl IntoIterator<Item = (i32, [u8; 4], u16)>) -> Self {
        Self {
            #[cfg(test)]
            unrestricted: false,
            endpoints: grants.into_iter().collect(),
        }
    }

    fn permits(&self, kind: Kind, ep: IpEndpoint) -> bool {
        let IpAddress::Ipv4(ip) = ep.addr;
        let proto = match kind {
            Kind::Stream => 6,
            Kind::Dgram => 17,
        };
        #[cfg(test)]
        if self.unrestricted {
            return true;
        }
        self.endpoints.contains(&(proto, ip.octets(), ep.port))
    }
}

/// Port reservations for one protocol.
#[derive(Clone, Copy, Debug)]
struct PortUse {
    holders: u32,
    listening: bool,
    reuse: bool,
}

#[derive(Debug)]
enum State {
    /// TCP socket with no smoltcp socket yet (fresh or only bound).
    Idle,
    /// `listen`: a pool of smoltcp listeners stands in for the backlog.
    Listening { pool: Vec<SocketHandle> },
    /// Connecting or connected TCP.
    Tcp(SocketHandle),
    /// UDP socket (created on bind, connect or first send).
    Udp(SocketHandle),
    /// Closed; nothing left.
    Closed,
}

/// One AF_INET socket descriptor's state.
#[derive(Debug)]
pub struct Sock {
    pub kind: Kind,
    state: State,
    /// Address from `bind` (or the implicit ephemeral bind).
    local: Option<IpEndpoint>,
    /// UDP default destination from `connect`.
    peer: Option<IpEndpoint>,
    /// Port reservation held (released on close).
    port_held: bool,
    pub nonblocking: bool,
    /// Pending error for `SO_ERROR` (cleared when read).
    pub so_error: i64,
    pub reuseaddr: bool,
    pub nodelay: bool,
    /// A connect is in flight and has not been reported yet.
    connecting: bool,
    shut_rd: bool,
    shut_wr: bool,
    /// Lives in the external interface's socket set (else loopback). An
    /// external [`Iface`] is minted only by [`iface::route`].
    ext: Iface,
}

use iface::Iface;

/// Interface selection as a type: [`Iface`] has a private field, so the
/// external interface can be named only by a value minted in [`iface::route`]
/// (the sole caller of the Verus-proved `admit` (tenant_route) and of
/// `EgressPolicy::permits`) or copied from an existing socket. rustc, not the
/// egress lint, rejects any other way onto the NIC.
mod iface {
    use super::{EgressPolicy, IpAddress, IpEndpoint, Kind, loopback_ip};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Iface {
        ext: bool,
    }

    impl Iface {
        /// The loopback interface (always safe to name).
        pub const LOOPBACK: Iface = Iface { ext: false };

        /// Does this name the external NIC?
        #[inline]
        pub fn is_ext(self) -> bool {
            self.ext
        }
    }

    /// The only constructor of an external [`Iface`]: classify `ep` and
    /// admit it only for an External route with an exact policy grant.
    pub(super) fn route(
        policy: &EgressPolicy,
        kind: Kind,
        ep: IpEndpoint,
        host: Option<u32>,
        bcast: Option<u32>,
    ) -> Result<(IpEndpoint, Iface), i64> {
        let IpAddress::Ipv4(ip) = ep.addr;
        use crate::tenant_route::{Route, admit, classify};
        let route = classify(u32::from_be_bytes(ip.octets()), host, bcast);
        // Only an External route consults the grant set (Verus: `admit`).
        let granted = route == Route::External && policy.permits(kind, ep);
        match admit(route, granted)? {
            true => Ok((ep, Iface { ext: true })),
            false => Ok((
                IpEndpoint::new(IpAddress::Ipv4(loopback_ip()), ep.port),
                Iface::LOOPBACK,
            )),
        }
    }
}

/// Readiness bits, matching `POLLIN`/`POLLOUT`/`POLLERR`/`POLLHUP`/`POLLRDHUP`.
pub const POLLIN: u16 = 0x1;
pub const POLLOUT: u16 = 0x4;
pub const POLLERR: u16 = 0x8;
pub const POLLHUP: u16 = 0x10;
pub const POLLRDHUP: u16 = 0x2000;

/// The network stack: interface, loopback device and every socket.
pub struct Stack {
    policy: EgressPolicy,
    iface: Interface,
    dev: Loopback,
    set: SocketSet<'static>,
    now_ms: u64,
    next_eph: u16,
    tcp_ports: BTreeMap<u16, PortUse>,
    udp_ports: BTreeMap<u16, PortUse>,
    /// Closed TCP sockets still draining FIN/ACK; freed once closed.
    draining: Vec<SocketHandle>,
    /// The external NIC interface, once attached ([`Stack::attach_ext`]).
    ext: Option<Box<Ext>>,
}

/// The NIC behind the external interface. An enum, not `dyn Device`, so
/// polling stays statically dispatched.
pub enum ExtNic {
    E1000(crate::smol_net::E1000Nic),
    /// AWS ENA on Nitro metal, attached after its boot DHCP + IMDS GET.
    Ena(crate::smol_net::EnaNic),
    /// Host tests: frames moved by hand to a peer interface.
    #[cfg(test)]
    Frames(crate::smol_net::FrameNic),
}

/// External Ethernet interface with its own socket set, so loopback
/// traffic can never leave through the NIC and vice versa.
struct Ext {
    iface: Interface,
    nic: ExtNic,
    set: SocketSet<'static>,
    addr: Ipv4Address,
    broadcast: Option<u32>,
    next_eph: u16,
    tcp_ports: BTreeSet<u16>,
    udp_ports: BTreeSet<u16>,
    draining: Vec<(SocketHandle, u16)>,
}

fn loopback_ip() -> Ipv4Address {
    Ipv4Address::new(127, 0, 0, 1)
}

/// Parse a `struct sockaddr_in`.
pub fn parse_sockaddr(raw: &[u8]) -> Result<IpEndpoint, i64> {
    if raw.len() < 2 {
        return Err(EINVAL);
    }
    if u16::from_le_bytes([raw[0], raw[1]]) != AF_INET {
        return Err(EAFNOSUPPORT);
    }
    if raw.len() < 16 {
        return Err(EINVAL);
    }
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let ip = Ipv4Address::new(raw[4], raw[5], raw[6], raw[7]);
    Ok(IpEndpoint::new(IpAddress::Ipv4(ip), port))
}

/// Encode a `struct sockaddr_in`.
pub fn encode_sockaddr(ep: IpEndpoint) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..2].copy_from_slice(&AF_INET.to_le_bytes());
    out[2..4].copy_from_slice(&ep.port.to_be_bytes());
    let IpAddress::Ipv4(ip) = ep.addr;
    out[4..8].copy_from_slice(&ip.octets());
    out
}

fn unspecified(port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), port)
}

impl Sock {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            state: State::Idle,
            local: None,
            peer: None,
            port_held: false,
            nonblocking: false,
            so_error: 0,
            reuseaddr: false,
            nodelay: false,
            connecting: false,
            shut_rd: false,
            shut_wr: false,
            ext: Iface::LOOPBACK,
        }
    }

    pub fn is_listening(&self) -> bool {
        matches!(self.state, State::Listening { .. })
    }
}

impl Stack {
    /// Unrestricted external unicast for transport unit tests only.
    #[cfg(test)]
    pub fn new(now_ms: u64) -> Self {
        Self::with_policy(
            now_ms,
            EgressPolicy {
                unrestricted: true,
                ..Default::default()
            },
        )
    }

    pub fn with_policy(now_ms: u64, policy: EgressPolicy) -> Self {
        let mut dev = Loopback::new(Medium::Ip);
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut dev,
            Instant::from_millis(now_ms as i64),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(loopback_ip()), 8));
        });
        Self {
            policy,
            iface,
            dev,
            set: SocketSet::new(Vec::new()),
            now_ms,
            next_eph: *EPHEMERAL.start(),
            tcp_ports: BTreeMap::new(),
            udp_ports: BTreeMap::new(),
            draining: Vec::new(),
            ext: None,
        }
    }

    /// Temporarily lend the single NIC transport to a tenant's loopback stack.
    /// The socket set, reservations, and outstanding FINs move as one unit.
    pub fn with_loopback<R>(&mut self, private: &mut Stack, f: impl FnOnce(&mut Stack) -> R) -> R {
        struct Loan<'a>(&'a mut Stack, &'a mut Stack);
        impl Drop for Loan<'_> {
            fn drop(&mut self) {
                self.0.ext = self.1.ext.take();
                self.0.now_ms = self.1.now_ms;
            }
        }
        assert!(private.ext.is_none());
        private.now_ms = private.now_ms.max(self.now_ms);
        private.ext = self.ext.take();
        let loan = Loan(self, private);
        f(loan.1)
    }

    /// Advance time and move packets until the loopback is quiet.
    pub fn poll(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
        let now = Instant::from_millis(self.now_ms as i64);
        for _ in 0..64 {
            let r = self.iface.poll(now, &mut self.dev, &mut self.set);
            if r == PollResult::None {
                break;
            }
        }
        if let Some(e) = self.ext.as_mut() {
            for _ in 0..64 {
                let r = match &mut e.nic {
                    ExtNic::E1000(n) => e.iface.poll(now, n, &mut e.set),
                    ExtNic::Ena(n) => e.iface.poll(now, n, &mut e.set),
                    #[cfg(test)]
                    ExtNic::Frames(n) => e.iface.poll(now, n, &mut e.set),
                };
                if r == PollResult::None {
                    break;
                }
            }
            e.draining.retain(|&(h, port)| {
                if e.set.get::<tcp::Socket>(h).state() != tcp::State::Closed {
                    return true;
                }
                e.set.remove(h);
                e.tcp_ports.remove(&port);
                false
            });
        }
        let set = &mut self.set;
        self.draining.retain(|&h| {
            let done = matches!(
                set.get::<tcp::Socket>(h).state(),
                tcp::State::Closed | tcp::State::TimeWait
            );
            if done {
                set.remove(h);
            }
            !done
        });
    }

    /// Attach the external NIC with its (DHCP) address and default route.
    /// Non-loopback destinations then route through it.
    pub fn attach_ext(&mut self, mut nic: ExtNic, mac: [u8; 6], cfg: crate::smol_net::Ipv4Config) {
        let now = Instant::from_millis(self.now_ms as i64);
        if self.ext.is_some() {
            return;
        } // Live handles cannot migrate to a replacement NIC.
        let config = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        let mut iface = match &mut nic {
            ExtNic::E1000(n) => Interface::new(config, n, now),
            ExtNic::Ena(n) => Interface::new(config, n, now),
            #[cfg(test)]
            ExtNic::Frames(n) => Interface::new(config, n, now),
        };
        let addr = Ipv4Address::from_octets(cfg.addr);
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(addr), cfg.prefix));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::from_octets(cfg.gateway));
        self.ext = Some(Box::new(Ext {
            iface,
            nic,
            set: SocketSet::new(Vec::new()),
            addr,
            broadcast: smoltcp::wire::Ipv4Cidr::new(addr, cfg.prefix)
                .broadcast()
                .map(|ip| u32::from_be_bytes(ip.octets())),
            next_eph: *EPHEMERAL.start(),
            tcp_ports: BTreeSet::new(),
            udp_ports: BTreeSet::new(),
            draining: Vec::new(),
        }));
    }

    /// The external address, if a NIC is attached.
    pub fn ext_addr(&self) -> Option<Ipv4Address> {
        self.ext.as_ref().map(|e| e.addr)
    }

    /// Sockets live on the external NIC: frames arrive without an
    /// interrupt wakeup, so blocked callers must poll.
    pub fn ext_active(&self) -> bool {
        self.ext
            .as_ref()
            .is_some_and(|e| e.set.iter().next().is_some())
    }

    /// When the external interface next needs a poll for its own timers
    /// (TCP retransmit, delayed ACK, keepalive), in stack milliseconds;
    /// `None` if nothing is scheduled. With interrupt-driven NIC completions
    /// this is the only timed wakeup blocked callers need.
    pub fn ext_poll_at_ms(&mut self) -> Option<u64> {
        let now = Instant::from_millis(self.now_ms as i64);
        let e = self.ext.as_mut()?;
        e.iface
            .poll_at(now, &e.set)
            .map(|t| t.total_millis().max(0) as u64)
    }

    #[cfg(test)]
    fn ext_frames(&mut self) -> &mut crate::smol_net::FrameNic {
        match self.ext.as_mut().map(|e| &mut e.nic) {
            Some(ExtNic::Frames(n)) => n,
            _ => panic!("no frame NIC"),
        }
    }

    fn sref(&self, ext: Iface) -> &SocketSet<'static> {
        match (ext.is_ext(), self.ext.as_ref()) {
            (true, Some(e)) => &e.set,
            (false, _) => &self.set,
            (true, None) => unreachable!("external handle requires its NIC transport"),
        }
    }

    fn smut(&mut self, ext: Iface) -> &mut SocketSet<'static> {
        match (ext.is_ext(), self.ext.as_mut()) {
            (true, Some(e)) => &mut e.set,
            (false, _) => &mut self.set,
            (true, None) => unreachable!("external handle requires its NIC transport"),
        }
    }

    /// Route a destination: `0.0.0.0` means this host (Linux), 127.0.0.1 is
    /// loopback. Permitted nonlocal unicast uses the attached external NIC.
    /// Returns the destination and its interface (see [`iface::route`]).
    fn route(&self, kind: Kind, ep: IpEndpoint) -> Result<(IpEndpoint, Iface), i64> {
        let host = self
            .ext
            .as_ref()
            .map(|e| u32::from_be_bytes(e.addr.octets()));
        let bcast = self.ext.as_ref().and_then(|e| e.broadcast);
        iface::route(&self.policy, kind, ep, host, bcast)
    }

    fn pump(&mut self) {
        let now = self.now_ms;
        self.poll(now);
    }

    fn ports(&mut self, kind: Kind) -> &mut BTreeMap<u16, PortUse> {
        match kind {
            Kind::Stream => &mut self.tcp_ports,
            Kind::Dgram => &mut self.udp_ports,
        }
    }

    /// Reserve `port` (0 picks an ephemeral one).
    fn reserve(&mut self, kind: Kind, port: u16, reuse: bool) -> Result<u16, i64> {
        if port != 0 {
            let ports = self.ports(kind);
            match ports.get_mut(&port) {
                Some(u) if u.listening || !(u.reuse && reuse) => return Err(EADDRINUSE),
                Some(u) => u.holders += 1,
                None => {
                    ports.insert(
                        port,
                        PortUse {
                            holders: 1,
                            listening: false,
                            reuse,
                        },
                    );
                }
            }
            return Ok(port);
        }
        let span = (EPHEMERAL.end() - EPHEMERAL.start()) as u32 + 1;
        for _ in 0..span {
            let p = self.next_eph;
            self.next_eph = if p == *EPHEMERAL.end() {
                *EPHEMERAL.start()
            } else {
                p + 1
            };
            if !self.ports(kind).contains_key(&p) {
                self.ports(kind).insert(
                    p,
                    PortUse {
                        holders: 1,
                        listening: false,
                        reuse,
                    },
                );
                return Ok(p);
            }
        }
        Err(EADDRNOTAVAIL)
    }

    fn release(&mut self, kind: Kind, port: u16, listening: bool) {
        let ports = self.ports(kind);
        if let Some(u) = ports.get_mut(&port) {
            if listening {
                u.listening = false;
            }
            u.holders = u.holders.saturating_sub(1);
            if u.holders == 0 {
                ports.remove(&port);
            }
        }
    }

    fn new_tcp(&mut self, nodelay: bool, ext: Iface) -> SocketHandle {
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
            tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
        );
        s.set_ack_delay(None);
        s.set_nagle_enabled(!nodelay);
        self.smut(ext).add(s)
    }

    fn new_udp(&mut self, ext: Iface) -> SocketHandle {
        let s = udp::Socket::new(
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_SLOTS],
                vec![0u8; UDP_BUF],
            ),
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; UDP_SLOTS],
                vec![0u8; UDP_BUF],
            ),
        );
        self.smut(ext).add(s)
    }

    /// `bind(2)`.
    pub fn bind(&mut self, s: &mut Sock, ep: IpEndpoint) -> Result<(), i64> {
        if s.local.is_some() || !matches!(s.state, State::Idle) {
            return Err(EINVAL);
        }
        let IpAddress::Ipv4(ip) = ep.addr;
        // Tenant servers may listen locally, not claim a host-facing port.
        if !ip.is_unspecified() && self.ext_addr() == Some(ip) {
            return Err(EACCES);
        }
        if !ip.is_unspecified() && ip != loopback_ip() {
            return Err(EADDRNOTAVAIL);
        }
        let port = self.reserve(s.kind, ep.port, s.reuseaddr)?;
        s.ext = Iface::LOOPBACK;
        s.port_held = true;
        s.local = Some(IpEndpoint::new(ep.addr, port));
        if s.kind == Kind::Dgram {
            self.udp_open(s, None)?;
        }
        Ok(())
    }

    fn ensure_bound(&mut self, s: &mut Sock) -> Result<IpEndpoint, i64> {
        if let Some(l) = s.local {
            return Ok(l);
        }
        let port = if s.ext.is_ext() {
            let e = self.ext.as_mut().ok_or(ENETUNREACH)?;
            let ports = match s.kind {
                Kind::Stream => &mut e.tcp_ports,
                Kind::Dgram => &mut e.udp_ports,
            };
            EPHEMERAL
                .find_map(|_| {
                    let p = e.next_eph;
                    e.next_eph = if p == *EPHEMERAL.end() {
                        *EPHEMERAL.start()
                    } else {
                        p + 1
                    };
                    ports.insert(p).then_some(p)
                })
                .ok_or(EADDRNOTAVAIL)?
        } else {
            self.reserve(s.kind, 0, s.reuseaddr)?
        };
        s.port_held = true;
        let l = unspecified(port);
        s.local = Some(l);
        Ok(l)
    }

    /// Open the UDP socket in the set for `ext` (fixed once opened: an
    /// already-open socket on the other interface cannot reach `ext`).
    fn udp_open(&mut self, s: &mut Sock, ext: Option<Iface>) -> Result<SocketHandle, i64> {
        if let State::Udp(h) = s.state {
            if ext.is_some_and(|e| e != s.ext) {
                return Err(ENETUNREACH);
            }
            return Ok(h);
        }
        if let Some(e) = ext {
            s.ext = e;
        }
        let local = self.ensure_bound(s)?;
        let h = self.new_udp(s.ext);
        self.smut(s.ext)
            .get_mut::<udp::Socket>(h)
            .bind(local.port)
            .map_err(|_| EINVAL)?;
        s.state = State::Udp(h);
        Ok(h)
    }

    /// `listen(2)`.
    pub fn listen(&mut self, s: &mut Sock, backlog: i32) -> Result<(), i64> {
        if s.kind != Kind::Stream {
            return Err(EOPNOTSUPP);
        }
        // Even a failed external connect must not turn into a NIC listener.
        if s.ext.is_ext() {
            return Err(EACCES);
        }
        // Linux queues backlog + 1 connections.
        let want = (backlog.max(0) as usize + 1).min(MAX_BACKLOG);
        match &mut s.state {
            State::Idle => {}
            State::Listening { pool } => {
                // Re-listen adjusts the backlog.
                let port = s.local.map_or(0, |l| l.port);
                while pool.len() < want {
                    let h = self.new_tcp(s.nodelay, s.ext);
                    let _ = self.smut(s.ext).get_mut::<tcp::Socket>(h).listen(port);
                    pool.push(h);
                }
                return Ok(());
            }
            _ => return Err(EINVAL),
        }
        let local = self.ensure_bound(s)?;
        if let Some(u) = self.tcp_ports.get_mut(&local.port) {
            if u.listening || u.holders > 1 {
                return Err(EADDRINUSE);
            }
            u.listening = true;
        }
        let mut pool = Vec::with_capacity(want);
        for _ in 0..want {
            let h = self.new_tcp(s.nodelay, s.ext);
            self.smut(s.ext)
                .get_mut::<tcp::Socket>(h)
                .listen(local.port)
                .map_err(|_| EINVAL)?;
            pool.push(h);
        }
        s.state = State::Listening { pool };
        Ok(())
    }

    /// `accept(2)`: a connected socket and its peer address.
    pub fn accept(&mut self, s: &mut Sock) -> Result<(Sock, IpEndpoint), i64> {
        self.pump();
        let nodelay = s.nodelay;
        let State::Listening { pool } = &mut s.state else {
            return Err(EINVAL);
        };
        let ready = pool.iter().position(|&h| {
            let t = self.sref(s.ext).get::<tcp::Socket>(h);
            !matches!(
                t.state(),
                tcp::State::Listen | tcp::State::SynReceived | tcp::State::Closed
            )
        });
        let Some(i) = ready else {
            return Err(EAGAIN);
        };
        let h = pool.remove(i);
        let port = s.local.map_or(0, |l| l.port);
        let fresh = {
            let mut t = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
                tcp::SocketBuffer::new(vec![0u8; TCP_BUF]),
            );
            t.set_ack_delay(None);
            t.set_nagle_enabled(!nodelay);
            let _ = t.listen(port);
            self.smut(s.ext).add(t)
        };
        pool.push(fresh);
        let t = self.sref(s.ext).get::<tcp::Socket>(h);
        let local = t.local_endpoint().unwrap_or(unspecified(port));
        let peer = t.remote_endpoint().unwrap_or(unspecified(0));
        if let Some(u) = self.tcp_ports.get_mut(&port) {
            u.holders += 1;
        }
        let mut c = Sock::new(Kind::Stream);
        c.state = State::Tcp(h);
        c.local = Some(local);
        c.port_held = true;
        c.nodelay = nodelay;
        c.ext = s.ext;
        Ok((c, peer))
    }

    /// `connect(2)`. Blocking callers retry on `-EAGAIN`.
    pub fn connect(&mut self, s: &mut Sock, ep: IpEndpoint) -> Result<(), i64> {
        if s.kind == Kind::Dgram {
            let (dst, ext) = self.route(s.kind, ep)?;
            self.udp_open(s, Some(ext))?;
            s.peer = Some(dst);
            return Ok(());
        }
        match s.state {
            State::Idle => {}
            State::Listening { .. } => return Err(EISCONN),
            State::Closed => return Err(EINVAL),
            State::Udp(_) => unreachable!("stream socket with UDP state"),
            State::Tcp(h) => {
                self.pump();
                let st = self.sref(s.ext).get::<tcp::Socket>(h).state();
                return match st {
                    tcp::State::SynSent | tcp::State::SynReceived => {
                        if s.nonblocking {
                            Err(EALREADY)
                        } else {
                            Err(EAGAIN)
                        }
                    }
                    tcp::State::Closed if s.connecting => {
                        s.connecting = false;
                        s.so_error = 0;
                        Err(ECONNREFUSED)
                    }
                    tcp::State::Closed => Err(ECONNREFUSED),
                    _ if s.connecting => {
                        s.connecting = false;
                        if s.nonblocking { Err(EISCONN) } else { Ok(()) }
                    }
                    _ => Err(EISCONN),
                };
            }
        }
        let (dst, ext) = self.route(s.kind, ep)?;
        if s.local.is_some() && s.ext != ext {
            // A reserved port belongs to its original interface.
            return Err(ENETUNREACH);
        }
        s.ext = ext;
        let local = self.ensure_bound(s)?;
        let src = match (ext.is_ext(), self.ext.as_ref()) {
            (true, Some(e)) => e.addr,
            _ => loopback_ip(),
        };
        let h = self.new_tcp(s.nodelay, s.ext);
        let r = match (ext.is_ext(), self.ext.as_mut()) {
            (true, Some(e)) => e.set.get_mut::<tcp::Socket>(h).connect(
                e.iface.context(),
                dst,
                IpEndpoint::new(IpAddress::Ipv4(src), local.port),
            ),
            _ => self.set.get_mut::<tcp::Socket>(h).connect(
                self.iface.context(),
                dst,
                IpEndpoint::new(IpAddress::Ipv4(src), local.port),
            ),
        };
        if r.is_err() {
            self.smut(s.ext).remove(h);
            return Err(EADDRNOTAVAIL);
        }
        s.local = Some(IpEndpoint::new(IpAddress::Ipv4(src), local.port));
        s.state = State::Tcp(h);
        s.connecting = true;
        self.pump();
        match self.sref(s.ext).get::<tcp::Socket>(h).state() {
            tcp::State::Established => {
                s.connecting = false;
                Ok(())
            }
            tcp::State::Closed => {
                s.connecting = false;
                Err(ECONNREFUSED)
            }
            _ if s.nonblocking => Err(EINPROGRESS),
            _ => Err(EAGAIN),
        }
    }

    /// `send`/`sendto`. `dst` is ignored for connected TCP (Linux).
    pub fn send(
        &mut self,
        s: &mut Sock,
        data: &[u8],
        dst: Option<IpEndpoint>,
    ) -> Result<usize, i64> {
        if s.shut_wr {
            return Err(EPIPE);
        }
        match s.kind {
            Kind::Dgram => {
                let (dst, ext) = self.route(s.kind, dst.or(s.peer).ok_or(EDESTADDRREQ)?)?;
                if data.len() > UDP_MAX {
                    return Err(EMSGSIZE);
                }
                let h = self.udp_open(s, Some(ext))?;
                let u = self.smut(s.ext).get_mut::<udp::Socket>(h);
                if !u.can_send() {
                    return Err(EAGAIN);
                }
                u.send_slice(data, dst).map_err(|_| EAGAIN)?;
                self.pump();
                Ok(data.len())
            }
            Kind::Stream => {
                let State::Tcp(h) = s.state else {
                    return Err(if s.is_listening() || matches!(s.state, State::Idle) {
                        ENOTCONN
                    } else {
                        EPIPE
                    });
                };
                if s.ext.is_ext() {
                    if let Some(peer) = self.sref(s.ext).get::<tcp::Socket>(h).remote_endpoint() {
                        self.route(Kind::Stream, peer)?;
                    }
                }
                self.pump();
                let t = self.smut(s.ext).get_mut::<tcp::Socket>(h);
                match t.state() {
                    tcp::State::SynSent | tcp::State::SynReceived => return Err(EAGAIN),
                    tcp::State::Closed if s.connecting => return Err(ECONNREFUSED),
                    _ => {}
                }
                if !t.may_send() {
                    return Err(if t.state() == tcp::State::Closed {
                        ECONNRESET
                    } else {
                        EPIPE
                    });
                }
                let n = t.send_slice(data).map_err(|_| EPIPE)?;
                if n == 0 && !data.is_empty() {
                    return Err(EAGAIN);
                }
                self.pump();
                Ok(n)
            }
        }
    }

    /// smoltcp binds UDP by local port. A connected descriptor must also
    /// match the remote endpoint, including for MSG_PEEK and poll/epoll.
    /// No pump inside: at most UDP_SLOTS already-queued datagrams are visited.
    fn udp_rx<'a>(&'a mut self, s: &Sock, h: SocketHandle) -> &'a mut udp::Socket<'static> {
        let u = self.smut(s.ext).get_mut::<udp::Socket>(h);
        if let Some(peer) = s.peer {
            while u.peek().is_ok_and(|(_, meta)| meta.endpoint != peer) {
                let _ = u.recv();
            }
        }
        u
    }

    /// `recv`/`recvfrom`: bytes read and the sender. `peek` leaves data
    /// queued. A UDP datagram larger than `buf` is truncated and the
    /// full length is returned in `.2` (for `MSG_TRUNC`).
    pub fn recv(
        &mut self,
        s: &mut Sock,
        buf: &mut [u8],
        peek: bool,
    ) -> Result<(usize, Option<IpEndpoint>, usize), i64> {
        self.pump();
        match s.state {
            State::Udp(h) => {
                let u = self.udp_rx(s, h);
                let r = if peek {
                    u.peek().map(|(d, m)| (d, *m))
                } else {
                    u.recv()
                };
                match r {
                    Ok((data, meta)) => {
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        Ok((n, Some(meta.endpoint), data.len()))
                    }
                    Err(_) if s.shut_rd => Ok((0, None, 0)),
                    Err(_) => Err(EAGAIN),
                }
            }
            State::Idle if s.kind == Kind::Dgram => Err(EAGAIN),
            State::Tcp(h) => {
                let t = self.smut(s.ext).get_mut::<tcp::Socket>(h);
                if t.can_recv() {
                    let n = if peek {
                        t.peek_slice(buf)
                    } else {
                        t.recv_slice(buf)
                    }
                    .map_err(|_| ECONNRESET)?;
                    self.pump();
                    return Ok((n, None, n));
                }
                match t.state() {
                    tcp::State::SynSent | tcp::State::SynReceived => Err(EAGAIN),
                    _ if s.shut_rd || !t.may_recv() => Ok((0, None, 0)),
                    _ => Err(EAGAIN),
                }
            }
            _ => Err(ENOTCONN),
        }
    }

    /// `shutdown(2)`: `how` is SHUT_RD (0), SHUT_WR (1) or SHUT_RDWR (2).
    pub fn shutdown(&mut self, s: &mut Sock, how: i32) -> Result<(), i64> {
        if !(0..=2).contains(&how) {
            return Err(EINVAL);
        }
        match s.state {
            State::Tcp(h) => {
                if how != 1 {
                    s.shut_rd = true;
                }
                if how != 0 && !s.shut_wr {
                    s.shut_wr = true;
                    self.smut(s.ext).get_mut::<tcp::Socket>(h).close();
                    self.pump();
                }
                Ok(())
            }
            State::Udp(_) if s.peer.is_some() => {
                s.shut_rd |= how != 1;
                s.shut_wr |= how != 0;
                Ok(())
            }
            _ => Err(ENOTCONN),
        }
    }

    /// Release the socket (last descriptor closed).
    pub fn close(&mut self, s: &mut Sock) {
        let listening = s.is_listening();
        match core::mem::replace(&mut s.state, State::Closed) {
            State::Tcp(h) => {
                let t = self.smut(s.ext).get_mut::<tcp::Socket>(h);
                if t.can_recv() {
                    // Unread data: reset like Linux.
                    t.abort();
                } else {
                    t.close();
                }
                if s.ext.is_ext() {
                    self.ext
                        .as_mut()
                        .unwrap()
                        .draining
                        .push((h, s.local.unwrap().port));
                    s.port_held = false; // Reservation follows the FIN through TIME_WAIT.
                } else {
                    self.draining.push(h);
                }
            }
            State::Listening { pool } => {
                for h in pool {
                    self.smut(s.ext).get_mut::<tcp::Socket>(h).abort();
                    self.draining.push(h);
                }
            }
            State::Udp(h) => {
                self.smut(s.ext).remove(h);
            }
            State::Idle | State::Closed => {}
        }
        if s.port_held {
            s.port_held = false;
            if let Some(l) = s.local {
                if s.ext.is_ext() {
                    let e = self.ext.as_mut().unwrap();
                    match s.kind {
                        Kind::Stream => e.tcp_ports.remove(&l.port),
                        Kind::Dgram => e.udp_ports.remove(&l.port),
                    };
                } else {
                    self.release(s.kind, l.port, listening);
                }
            }
        }
        self.pump();
    }

    /// `getsockname`.
    pub fn local_addr(&self, s: &Sock) -> IpEndpoint {
        if let State::Tcp(h) = s.state {
            if let Some(l) = self.sref(s.ext).get::<tcp::Socket>(h).local_endpoint() {
                return l;
            }
        }
        s.local.unwrap_or(unspecified(0))
    }

    /// `getpeername`.
    pub fn peer_addr(&self, s: &Sock) -> Result<IpEndpoint, i64> {
        match s.state {
            State::Tcp(h) => {
                let t = self.sref(s.ext).get::<tcp::Socket>(h);
                match t.state() {
                    tcp::State::SynSent | tcp::State::SynReceived | tcp::State::Closed => {
                        Err(ENOTCONN)
                    }
                    _ => t.remote_endpoint().ok_or(ENOTCONN),
                }
            }
            State::Udp(_) => s.peer.ok_or(ENOTCONN),
            _ => Err(ENOTCONN),
        }
    }

    /// `TCP_NODELAY`.
    pub fn set_nodelay(&mut self, s: &mut Sock, on: bool) {
        s.nodelay = on;
        if let State::Tcp(h) = s.state {
            self.smut(s.ext)
                .get_mut::<tcp::Socket>(h)
                .set_nagle_enabled(!on);
        }
    }

    /// `SO_ERROR`: the pending error, cleared on read.
    pub fn take_error(&mut self, s: &mut Sock) -> i64 {
        self.pump();
        if let State::Tcp(h) = s.state {
            if s.connecting && self.sref(s.ext).get::<tcp::Socket>(h).state() == tcp::State::Closed
            {
                s.connecting = false;
                return ECONNREFUSED;
            }
        }
        core::mem::take(&mut s.so_error)
    }

    /// poll/epoll readiness.
    pub fn readiness(&mut self, s: &Sock) -> u16 {
        self.pump();
        match &s.state {
            State::Listening { pool } => {
                let any = pool.iter().any(|&h| {
                    !matches!(
                        self.sref(s.ext).get::<tcp::Socket>(h).state(),
                        tcp::State::Listen | tcp::State::SynReceived | tcp::State::Closed
                    )
                });
                if any { POLLIN } else { 0 }
            }
            State::Tcp(h) => {
                let t = self.sref(s.ext).get::<tcp::Socket>(*h);
                let mut r = 0;
                match t.state() {
                    tcp::State::SynSent | tcp::State::SynReceived => return 0,
                    tcp::State::Closed if s.connecting => return POLLOUT | POLLERR | POLLHUP,
                    _ => {}
                }
                if t.can_recv() || !t.may_recv() || s.shut_rd {
                    r |= POLLIN;
                }
                if !t.may_recv() {
                    r |= POLLRDHUP;
                }
                if t.can_send() || !t.may_send() {
                    r |= POLLOUT;
                }
                if t.state() == tcp::State::Closed || (!t.may_send() && !t.may_recv()) {
                    r |= POLLHUP;
                }
                r
            }
            State::Udp(h) => {
                let u = self.udp_rx(s, *h);
                let mut r = 0;
                if u.can_recv() || s.shut_rd {
                    r |= POLLIN;
                }
                if u.can_send() {
                    r |= POLLOUT;
                }
                r
            }
            State::Idle if s.kind == Kind::Dgram => POLLOUT,
            State::Idle => POLLOUT | POLLHUP,
            State::Closed => POLLHUP,
        }
    }

    /// Number of live smoltcp sockets (leak checks).
    pub fn socket_count(&self) -> usize {
        self.set.iter().count() + self.ext.as_ref().map_or(0, |e| e.set.iter().count())
    }
}

#[cfg(test)]
#[path = "inet_egress_tests.rs"]
mod egress_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn lo(port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::Ipv4(loopback_ip()), port)
    }

    fn connect_pair(st: &mut Stack, port: u16) -> (Sock, Sock, Sock) {
        let mut l = Sock::new(Kind::Stream);
        st.bind(&mut l, lo(port)).unwrap();
        st.listen(&mut l, 4).unwrap();
        let mut c = Sock::new(Kind::Stream);
        c.nonblocking = true;
        let r = st.connect(&mut c, lo(port));
        assert!(r == Ok(()) || r == Err(EINPROGRESS), "{r:?}");
        let (a, peer) = st.accept(&mut l).unwrap();
        assert_eq!(peer, st.local_addr(&c));
        (l, c, a)
    }

    #[test]
    fn connected_udp_ignores_foreign_sender_in_poll_peek_and_read() {
        let mut st = Stack::new(0);
        let (mut listener, mut peer, mut other) = (
            Sock::new(Kind::Dgram),
            Sock::new(Kind::Dgram),
            Sock::new(Kind::Dgram),
        );
        st.bind(&mut listener, lo(4401)).unwrap();
        st.bind(&mut peer, lo(4402)).unwrap();
        st.bind(&mut other, lo(4403)).unwrap();
        st.connect(&mut listener, lo(4402)).unwrap();
        st.send(&mut other, b"X", Some(lo(4401))).unwrap();
        assert_eq!(st.readiness(&listener) & POLLIN, 0);
        assert_eq!(st.recv(&mut listener, &mut [0], true), Err(EAGAIN));
        st.send(&mut other, b"Y", Some(lo(4401))).unwrap();
        st.send(&mut peer, b"P", Some(lo(4401))).unwrap();
        let mut byte = [0];
        for peek in [true, false] {
            assert_eq!(
                st.recv(&mut listener, &mut byte, peek),
                Ok((1, Some(lo(4402)), 1))
            );
            assert_eq!(byte, *b"P");
        }
        assert_eq!(st.readiness(&listener) & POLLIN, 0);
    }

    #[test]
    fn private_loopbacks_share_only_external_transport() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        let mut host = Stack::new(10);
        host.attach_ext(
            ExtNic::Frames(FrameNic::new()),
            [2, 0, 0, 0, 0, 1],
            Ipv4Config {
                addr: [10, 0, 2, 15],
                prefix: 24,
                gateway: [10, 0, 2, 2],
            },
        );
        let (mut a, mut b) = (Stack::new(0), Stack::new(0));
        let (mut la, mut lb) = (Sock::new(Kind::Dgram), Sock::new(Kind::Dgram));
        host.with_loopback(&mut a, |st| st.bind(&mut la, lo(9000)))
            .unwrap();
        host.with_loopback(&mut b, |st| {
            st.bind(&mut lb, lo(9000)).unwrap();
            st.send(&mut lb, b"b", Some(lo(9000))).unwrap();
        });
        let mut buf = [0; 1];
        assert_eq!(
            host.with_loopback(&mut a, |st| st.recv(&mut la, &mut buf, false)),
            Err(EAGAIN)
        );
        host.with_loopback(&mut b, |st| st.recv(&mut lb, &mut buf, false))
            .unwrap();
        assert_eq!(&buf, b"b");
        let dst = IpEndpoint::new(IpAddress::v4(10, 0, 2, 2), 9000);
        for kind in [Kind::Dgram, Kind::Stream] {
            let (mut x, mut y) = (Sock::new(kind), Sock::new(kind));
            let port = host.with_loopback(&mut a, |st| {
                let result = st.connect(&mut x, dst);
                assert!(result == Ok(()) || result == Err(EAGAIN));
                st.local_addr(&x).port
            });
            // Force a wraparound collision against the first tenant's live port.
            host.ext.as_mut().unwrap().next_eph = port;
            host.with_loopback(&mut b, |st| {
                let result = st.connect(&mut y, dst);
                assert!(result == Ok(()) || result == Err(EAGAIN));
                assert_ne!(st.local_addr(&y).port, port);
                let mut bound = Sock::new(kind);
                st.bind(&mut bound, unspecified(port)).unwrap();
                assert_eq!(st.connect(&mut bound, dst), Err(ENETUNREACH));
                st.close(&mut bound);
                st.close(&mut y);
            });
            host.with_loopback(&mut a, |st| st.close(&mut x));
        }
        assert!(a.ext.is_none() && b.ext.is_none());
    }

    #[test]
    fn sockaddr_roundtrip_and_errors() {
        let ep = lo(8080);
        assert_eq!(parse_sockaddr(&encode_sockaddr(ep)), Ok(ep));
        assert_eq!(parse_sockaddr(&[10, 0]), Err(EAFNOSUPPORT));
        assert_eq!(parse_sockaddr(&[2, 0, 0]), Err(EINVAL));
        assert_eq!(parse_sockaddr(&[]), Err(EINVAL));
    }

    #[test]
    fn tcp_loopback_echo_and_eof() {
        let mut st = Stack::new(0);
        let (mut l, mut c, mut a) = connect_pair(&mut st, 7000);
        assert_eq!(st.connect(&mut c, lo(7000)), Err(EISCONN));
        assert_eq!(st.send(&mut c, b"ping", None), Ok(4));
        let mut buf = [0u8; 16];
        assert_eq!(st.recv(&mut a, &mut buf, true).unwrap().0, 4);
        assert_eq!(st.recv(&mut a, &mut buf, false).unwrap().0, 4);
        assert_eq!(&buf[..4], b"ping");
        assert_eq!(st.recv(&mut a, &mut buf, false), Err(EAGAIN));
        assert_eq!(st.send(&mut a, b"pong!", None), Ok(5));
        assert_eq!(st.recv(&mut c, &mut buf, false).unwrap().0, 5);
        assert_eq!(st.peer_addr(&a).unwrap(), st.local_addr(&c));
        assert_eq!(st.peer_addr(&c).unwrap(), lo(7000));
        // Half close: the peer reads EOF, can still send back.
        st.shutdown(&mut c, 1).unwrap();
        assert_eq!(st.recv(&mut a, &mut buf, false).unwrap().0, 0);
        assert_ne!(st.readiness(&a) & POLLRDHUP, 0);
        assert_eq!(st.send(&mut c, b"x", None), Err(EPIPE));
        assert_eq!(st.send(&mut a, b"late", None), Ok(4));
        assert_eq!(st.recv(&mut c, &mut buf, false).unwrap().0, 4);
        st.close(&mut a);
        st.close(&mut c);
        st.close(&mut l);
        st.poll(10_000);
        assert_eq!(st.socket_count(), 0);
        assert!(st.tcp_ports.is_empty());
    }

    #[test]
    fn connect_refused_and_errors() {
        let mut st = Stack::new(0);
        let mut c = Sock::new(Kind::Stream);
        assert_eq!(st.connect(&mut c, lo(9)), Err(ECONNREFUSED));
        let mut n = Sock::new(Kind::Stream);
        n.nonblocking = true;
        let r = st.connect(&mut n, lo(9));
        assert!(r == Err(ECONNREFUSED) || r == Err(EINPROGRESS));
        let mut u = Sock::new(Kind::Stream);
        assert_eq!(
            st.connect(
                &mut u,
                IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 80)
            ),
            Err(ENETUNREACH)
        );
        let mut buf = [0u8; 4];
        assert_eq!(st.recv(&mut u, &mut buf, false), Err(ENOTCONN));
        assert_eq!(st.send(&mut u, b"x", None), Err(ENOTCONN));
        assert_eq!(st.peer_addr(&u), Err(ENOTCONN));
        assert_eq!(st.shutdown(&mut u, 1), Err(ENOTCONN));
        assert_eq!(st.shutdown(&mut u, 7), Err(EINVAL));
    }

    #[test]
    fn bind_conflicts_and_reuseaddr() {
        let mut st = Stack::new(0);
        let mut a = Sock::new(Kind::Stream);
        st.bind(&mut a, lo(5000)).unwrap();
        assert_eq!(st.bind(&mut a, lo(5001)), Err(EINVAL));
        let mut b = Sock::new(Kind::Stream);
        assert_eq!(st.bind(&mut b, lo(5000)), Err(EADDRINUSE));
        let mut x = Sock::new(Kind::Stream);
        assert_eq!(
            st.bind(
                &mut x,
                IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(10, 1, 1, 1)), 1)
            ),
            Err(EADDRNOTAVAIL)
        );
        st.close(&mut a);
        st.bind(&mut b, lo(5000)).unwrap();
        // UDP ports are separate from TCP ones.
        let mut u = Sock::new(Kind::Dgram);
        st.bind(&mut u, lo(5000)).unwrap();
        // SO_REUSEADDR on both lets two non-listening sockets share a port.
        let mut r1 = Sock::new(Kind::Stream);
        r1.reuseaddr = true;
        st.bind(&mut r1, lo(5100)).unwrap();
        let mut r2 = Sock::new(Kind::Stream);
        r2.reuseaddr = true;
        st.bind(&mut r2, lo(5100)).unwrap();
        assert_eq!(st.listen(&mut r1, 1), Err(EADDRINUSE));
        // Ephemeral bind fills in a port.
        let mut e = Sock::new(Kind::Stream);
        st.bind(&mut e, unspecified(0)).unwrap();
        assert!(EPHEMERAL.contains(&st.local_addr(&e).port));
    }

    #[test]
    fn backlog_accepts_several_and_readiness() {
        let mut st = Stack::new(0);
        let mut l = Sock::new(Kind::Stream);
        st.bind(&mut l, lo(6000)).unwrap();
        st.listen(&mut l, 2).unwrap();
        assert_eq!(st.readiness(&l), 0);
        let mut buf = [0u8; 4];
        let mut rs = Vec::new();
        let mut cs: Vec<Sock> = (0..4)
            .map(|_| {
                let mut c = Sock::new(Kind::Stream);
                c.nonblocking = true;
                rs.push(st.connect(&mut c, lo(6000)));
                c
            })
            .collect();
        assert_eq!(st.readiness(&l), POLLIN);
        let (mut a1, _) = st.accept(&mut l).unwrap();
        let (mut a2, _) = st.accept(&mut l).unwrap();
        let (mut a3, _) = st.accept(&mut l).unwrap();
        // Past backlog + 1 a loopback SYN finds no listener and is reset.
        // Known gap: Linux drops it so the client retries.
        assert_eq!(rs[3], Err(ECONNREFUSED));
        assert_eq!(st.accept(&mut l).err(), Some(EAGAIN));
        assert_eq!(st.send(&mut cs[0], b"one", None), Ok(3));
        assert_ne!(st.readiness(&a1) & POLLIN, 0);
        assert_eq!(st.readiness(&a2) & POLLIN, 0);
        assert_ne!(st.readiness(&a2) & POLLOUT, 0);
        assert_eq!(st.recv(&mut a1, &mut buf, false).unwrap().0, 3);
        for c in cs.iter_mut() {
            st.close(c);
        }
        st.close(&mut a1);
        st.close(&mut a2);
        st.close(&mut a3);
        st.close(&mut l);
    }

    #[test]
    fn udp_sendto_recvfrom_connect_trunc() {
        let mut st = Stack::new(0);
        let mut srv = Sock::new(Kind::Dgram);
        st.bind(&mut srv, lo(5353)).unwrap();
        let mut cli = Sock::new(Kind::Dgram);
        assert_eq!(st.send(&mut cli, b"x", None), Err(EDESTADDRREQ));
        assert_eq!(st.send(&mut cli, b"hello", Some(lo(5353))), Ok(5));
        let mut buf = [0u8; 3];
        let (n, from, full) = st.recv(&mut srv, &mut buf, false).unwrap();
        assert_eq!((n, full, &buf[..]), (3, 5, &b"hel"[..]));
        assert_eq!(from, Some(st.local_addr(&cli)).map(|l| lo(l.port)));
        assert_eq!(st.recv(&mut srv, &mut buf, false), Err(EAGAIN));
        st.connect(&mut cli, lo(5353)).unwrap();
        assert_eq!(st.send(&mut cli, b"ab", None), Ok(2));
        let mut big = [0u8; 8];
        assert_eq!(st.recv(&mut srv, &mut big, true).unwrap().0, 2);
        assert_eq!(st.recv(&mut srv, &mut big, false).unwrap().0, 2);
        assert_eq!(st.peer_addr(&cli), Ok(lo(5353)));
        st.close(&mut cli);
        st.close(&mut srv);
        assert_eq!(st.socket_count(), 0);
        assert!(st.udp_ports.is_empty());
    }

    #[test]
    fn exact_grants_stay_with_namespace_during_nic_loan() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        let addr = [10, 0, 2, 2];
        let ep = IpEndpoint::new(IpAddress::Ipv4(addr.into()), 53);
        let imds = [169, 254, 169, 254];
        let mut owner = Stack::new(0);
        owner.attach_ext(
            ExtNic::Frames(FrameNic::new()),
            [2, 0, 0, 0, 0, 1],
            Ipv4Config {
                addr: [10, 0, 2, 15],
                prefix: 24,
                gateway: addr,
            },
        );
        let mut denied = Stack::with_policy(0, EgressPolicy::default());
        let mut allowed =
            Stack::with_policy(0, EgressPolicy::only([(17, addr, 53), (17, imds, 80)]));
        owner.with_loopback(&mut denied, |st| {
            assert_eq!(
                st.send(&mut Sock::new(Kind::Dgram), b"x", Some(ep)),
                Err(EACCES)
            );
            connect_pair(st, 7000);
            assert!(st.ext_frames().pop_tx().is_none());
        });
        owner.with_loopback(&mut allowed, |st| {
            let mut u = Sock::new(Kind::Dgram);
            assert_eq!(st.connect(&mut Sock::new(Kind::Stream), ep), Err(EACCES));
            for forbidden in [
                IpEndpoint::new(ep.addr, 54),
                IpEndpoint::new(IpAddress::v4(10, 0, 2, 3), 53),
                IpEndpoint::new(IpAddress::Ipv4(imds.into()), 80),
            ] {
                assert_eq!(st.connect(&mut u, forbidden), Err(EACCES));
                assert_eq!(st.send(&mut u, b"x", Some(forbidden)), Err(EACCES));
            }
            assert!(u.local.is_none());
            assert!(st.ext_frames().pop_tx().is_none());
            st.connect(&mut u, ep).unwrap();
            let bound = u.local.expect("connected UDP socket owns a local port");
            for forbidden in [
                IpEndpoint::new(ep.addr, 54),
                IpEndpoint::new(IpAddress::Ipv4(imds.into()), 80),
            ] {
                assert_eq!(st.connect(&mut u, forbidden), Err(EACCES));
                assert_eq!(u.peer, Some(ep));
                assert_eq!(u.local, Some(bound));
                assert!(st.ext_frames().pop_tx().is_none());
            }
            assert_eq!(
                st.send(&mut u, b"x", Some(IpEndpoint::new(ep.addr, 54))),
                Err(EACCES)
            );
            assert_eq!(st.send(&mut u, b"x", None), Ok(1));
        });
    }

    #[test]
    fn metadata_denial_precedes_local_address_rewrite() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        let mut st = Stack::new(0);
        let addr = [169, 254, 169, 254];
        let ep = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(addr)), 443);
        assert_eq!(
            st.route(Kind::Stream, ep).map(|(e, i)| (e, i.is_ext())),
            Err(EACCES)
        );
        st.attach_ext(
            ExtNic::Frames(FrameNic::new()),
            [2, 0, 0, 0, 0, 1],
            Ipv4Config {
                addr,
                prefix: 16,
                gateway: [169, 254, 0, 1],
            },
        );
        assert_eq!(
            st.route(Kind::Stream, ep).map(|(e, i)| (e, i.is_ext())),
            Err(EACCES)
        );
        let ordinary = IpEndpoint::new(IpAddress::v4(192, 0, 2, 10), 443);
        assert_eq!(
            st.route(Kind::Stream, ordinary)
                .map(|(e, i)| (e, i.is_ext())),
            Ok((ordinary, true))
        );
        assert!(st.ext_frames().pop_tx().is_none());
    }

    #[test]
    fn attached_subnet_broadcast_is_not_a_tenant_unicast_route() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        for (prefix, last, blocked) in [
            (25, 127, true),
            (25, 126, false),
            (31, 15, false),
            (32, 15, false),
        ] {
            let mut st = Stack::new(0);
            st.attach_ext(
                ExtNic::Frames(FrameNic::new()),
                [2, 0, 0, 0, 0, 1],
                Ipv4Config {
                    addr: [10, 0, 2, 14],
                    prefix,
                    gateway: [10, 0, 2, 1],
                },
            );
            let dst = IpEndpoint::new(IpAddress::v4(10, 0, 2, last), 5432);
            if !blocked {
                assert_eq!(
                    st.route(Kind::Stream, dst).map(|(e, i)| (e, i.is_ext())),
                    Ok((dst, true))
                );
                continue;
            }
            let mut udp = Sock::new(Kind::Dgram);
            let mut tcp = Sock::new(Kind::Stream);
            assert_eq!(st.connect(&mut tcp, dst), Err(ENETUNREACH));
            assert_eq!(st.connect(&mut udp, dst), Err(ENETUNREACH));
            assert_eq!(st.send(&mut udp, b"x", Some(dst)), Err(ENETUNREACH));
            assert!(tcp.local.is_none() && udp.local.is_none());
            assert_eq!(st.socket_count(), 0);
            assert!(st.ext_frames().pop_tx().is_none());
        }
    }

    #[test]
    fn tenant_metadata_denied_before_socket_or_wire_activity() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        let mut st = Stack::new(0);
        st.attach_ext(
            ExtNic::Frames(FrameNic::new()),
            [2, 0, 0, 0, 0, 1],
            Ipv4Config {
                addr: [10, 0, 2, 15],
                prefix: 24,
                gateway: [10, 0, 2, 2],
            },
        );
        let ip = IpAddress::v4(169, 254, 169, 254);
        let mut tcp = Sock::new(Kind::Stream);
        let mut udp = Sock::new(Kind::Dgram);
        assert_eq!(st.connect(&mut tcp, IpEndpoint::new(ip, 80)), Err(EACCES));
        let dst = IpEndpoint::new(ip, 4321);
        assert_eq!(st.connect(&mut udp, dst), Err(EACCES));
        assert_eq!(st.send(&mut udp, b"x", Some(dst)), Err(EACCES));
        assert_eq!(st.send(&mut udp, b"x", None), Err(EDESTADDRREQ));
        assert!(tcp.local.is_none() && udp.local.is_none());
        st.connect(&mut udp, lo(5353)).unwrap();
        assert_eq!(st.send(&mut udp, b"x", Some(dst)), Err(EACCES));
        assert_eq!(st.peer_addr(&udp), Ok(lo(5353)));
        assert!(st.ext_frames().pop_tx().is_none());
    }

    /// A TCP client routed out the external NIC (ARP + gateway + handshake)
    /// to a smoltcp server on the far side of the wire, while loopback
    /// keeps working and never leaks onto the NIC.
    #[test]
    fn external_tcp_through_attached_nic() {
        use crate::smol_net::{FrameNic, Ipv4Config};
        let mut st = Stack::with_policy(0, EgressPolicy::only([(6, [10, 0, 2, 2], 18080)]));
        assert_eq!(
            st.connect(
                &mut Sock::new(Kind::Stream),
                IpEndpoint::new(IpAddress::v4(10, 0, 2, 2), 80)
            ),
            Err(ENETUNREACH)
        );
        let cfg = Ipv4Config {
            addr: [10, 0, 2, 15],
            prefix: 24,
            gateway: [10, 0, 2, 2],
        };
        st.attach_ext(ExtNic::Frames(FrameNic::new()), [2, 0, 0, 0, 0, 1], cfg);
        // Far side: 10.0.2.2 serving one TCP connection on 18080.
        let mut pnic = FrameNic::new();
        let mut piface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 9,
            ]))),
            &mut pnic,
            Instant::from_millis(0),
        );
        piface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24));
        });
        let mut pset = SocketSet::new(Vec::new());
        let ph = pset.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 4096]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        ));
        pset.get_mut::<tcp::Socket>(ph).listen(18080).unwrap();

        let mut c = Sock::new(Kind::Stream);
        c.nonblocking = true;
        let dst = IpEndpoint::new(IpAddress::v4(10, 0, 2, 2), 18080);
        assert_eq!(st.connect(&mut c, dst), Err(EINPROGRESS));
        let (lo_l, mut lo_c, mut lo_a) = connect_pair(&mut st, 7000);
        let mut got = Vec::new();
        let mut sent = false;
        let mut replied = false;
        for ms in 1..2000u64 {
            while let Some(f) = st.ext_frames().pop_tx() {
                // Only the external flow reaches the wire.
                assert!(
                    !f.windows(4).any(|w| w == [127, 0, 0, 1]),
                    "loopback leaked"
                );
                pnic.push_rx(f);
            }
            piface.poll(Instant::from_millis(ms as i64), &mut pnic, &mut pset);
            let p = pset.get_mut::<tcp::Socket>(ph);
            if p.can_recv() {
                p.recv(|b| {
                    got.extend_from_slice(b);
                    (b.len(), ())
                })
                .unwrap();
            }
            if got == b"ping" && !replied {
                p.send_slice(b"pong").unwrap();
                p.close();
                replied = true;
            }
            piface.poll(Instant::from_millis(ms as i64), &mut pnic, &mut pset);
            while let Some(f) = pnic.pop_tx() {
                st.ext_frames().push_rx(f);
            }
            st.poll(ms);
            if !sent && st.readiness(&c) & POLLOUT != 0 {
                assert_eq!(st.connect(&mut c, dst), Err(EISCONN));
                assert_eq!(st.send(&mut c, b"ping", None), Ok(4));
                sent = true;
            }
            if replied {
                let mut buf = [0u8; 16];
                if let Ok((n, _, _)) = st.recv(&mut c, &mut buf, false) {
                    if n == 0 {
                        break;
                    }
                    assert_eq!(&buf[..n], b"pong");
                }
            }
        }
        assert!(
            sent && replied,
            "external handshake/exchange did not complete"
        );
        assert_eq!(st.local_addr(&c).addr, IpAddress::v4(10, 0, 2, 15));
        assert_eq!(st.peer_addr(&c), Ok(dst));
        // Loopback still works alongside.
        assert_eq!(st.send(&mut lo_c, b"x", None), Ok(1));
        let mut b = [0u8; 4];
        assert_eq!(st.recv(&mut lo_a, &mut b, false).map(|r| r.0), Ok(1));
        // An actual loopback listener cannot be reached via the host address,
        // nor can a tenant bind that address to expose its own service.
        let host = IpEndpoint::new(IpAddress::v4(10, 0, 2, 15), 7000);
        for kind in [Kind::Stream, Kind::Dgram] {
            let mut denied = Sock::new(kind);
            assert_eq!(st.connect(&mut denied, host), Err(EACCES));
            assert_eq!(st.bind(&mut denied, host), Err(EACCES));
            assert!(denied.local.is_none());
            if kind == Kind::Dgram {
                assert_eq!(st.send(&mut denied, b"x", Some(host)), Err(EACCES));
            }
        }
        let mut l2 = lo_l;
        st.close(&mut l2);
        // UDP to a broadcast address has no route.
        let mut u = Sock::new(Kind::Dgram);
        assert_eq!(
            st.send(
                &mut u,
                b"x",
                Some(IpEndpoint::new(IpAddress::v4(255, 255, 255, 255), 9))
            ),
            Err(ENETUNREACH)
        );
    }
}

/// Malformed-input proofs for the user `sockaddr_in` decoder.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proof: for every byte string of every length up to 20 (callers pass
    /// at most 16), [`parse_sockaddr`] never panics, returns `Ok` exactly for
    /// AF_INET with at least 16 bytes, rejects the rest with `EINVAL` (short)
    /// or `EAFNOSUPPORT` (other family), and round-trips [`encode_sockaddr`].
    #[kani::proof]
    #[kani::unwind(22)]
    fn prove_parse_sockaddr_total_and_exact() {
        let buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 20);
        let raw = &buf[..len];
        let fam_ok = len >= 2 && u16::from_le_bytes([buf[0], buf[1]]) == AF_INET;
        match parse_sockaddr(raw) {
            Ok(ep) => {
                assert!(fam_ok && len >= 16);
                assert_eq!(ep.port, u16::from_be_bytes([buf[2], buf[3]]));
                assert_eq!(parse_sockaddr(&encode_sockaddr(ep)), Ok(ep));
            }
            Err(e) if e == EINVAL => assert!(len < 2 || (fam_ok && len < 16)),
            Err(e) => {
                assert_eq!(e, EAFNOSUPPORT);
                assert!(len >= 2 && !fam_ok);
            }
        }
    }
}
