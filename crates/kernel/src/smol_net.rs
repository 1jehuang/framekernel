//! Production-grade `no_std` TCP/IP networking powered by `smoltcp` (`#![forbid(unsafe_code)]`).
//!
//! Implements `smoltcp::phy::Device` over raw Ethernet frames (backed by an in-kernel
//! loopback queue for local/QEMU testing, and ready to wrap `hal::ena` TX/RX rings on AWS).

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

/// In-memory Ethernet frame device (implements `smoltcp::phy::Device`).
pub struct FrameNic {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

impl FrameNic {
    pub fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }

    pub fn push_rx(&mut self, frame: Vec<u8>) {
        self.rx.push_back(frame);
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }
}

/// Live AWS ENA `smoltcp::phy::Device` adapter (`#![forbid(unsafe_code)]`).
///
/// Wraps `hal::ena::Ena`, which owns the real TX/RX descriptor rings and DMA buffers, so
/// the same generic `http_get` path used with e1000 in QEMU runs over ENA on Nitro.
pub struct EnaNic {
    hw: hal::ena::Ena,
}

impl EnaNic {
    /// Reset the ENA, bring up admin queues and create polled TX/RX I/O queues.
    pub fn init_live(info: hal::ena::EnaInfo) -> Result<Self, &'static str> {
        Ok(Self {
            hw: hal::ena::Ena::init(&info)?,
        })
    }

    pub fn hw(&self) -> &hal::ena::Ena {
        &self.hw
    }

    pub fn hw_mut(&mut self) -> &mut hal::ena::Ena {
        &mut self.hw
    }

    pub fn mac(&self) -> [u8; 6] {
        self.hw.mac()
    }

    /// Total frames DMA'd onto the ENA TX ring.
    pub fn tx_packets(&self) -> u64 {
        self.hw.tx_packets()
    }

    /// Total frames received from the ENA RX completion queue.
    pub fn rx_packets(&self) -> u64 {
        self.hw.rx_packets()
    }
}

pub struct EnaTxToken<'a>(&'a mut hal::ena::Ena);

impl<'a> TxToken for EnaTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        // A full ring drops the frame like a real NIC; TCP retransmission recovers.
        let _ = self.0.transmit(&buf);
        res
    }
}

impl Device for EnaNic {
    type RxToken<'a> = FrameRxToken;
    type TxToken<'a> = EnaTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut buf = vec![0u8; hal::ena::BUF_SIZE];
        let n = self.hw.receive(&mut buf)?;
        buf.truncate(n);
        Some((FrameRxToken(buf), EnaTxToken(&mut self.hw)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.hw.tx_ready() {
            Some(EnaTxToken(&mut self.hw))
        } else {
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.max_burst_size = Some(1);
        caps
    }
}

pub struct FrameRxToken(Vec<u8>);

impl RxToken for FrameRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

pub struct FrameTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for FrameTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for FrameNic {
    type RxToken<'a> = FrameRxToken;
    type TxToken<'a> = FrameTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx
            .pop_front()
            .map(|buf| (FrameRxToken(buf), FrameTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(FrameTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps
    }
}

/// `smoltcp::phy::Device` over the HAL Intel e1000 driver (QEMU-testable external NIC).
pub struct E1000Nic {
    hw: hal::e1000::E1000,
}

impl E1000Nic {
    pub fn new(hw: hal::e1000::E1000) -> Self {
        Self { hw }
    }

    pub fn hw(&self) -> &hal::e1000::E1000 {
        &self.hw
    }
}

pub struct E1000TxToken<'a>(&'a mut hal::e1000::E1000);

impl<'a> TxToken for E1000TxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        // smoltcp has no TX error channel; a full ring drops the frame like a real NIC,
        // and TCP retransmission recovers.
        let _ = self.0.transmit(&buf);
        res
    }
}

impl Device for E1000Nic {
    type RxToken<'a> = FrameRxToken;
    type TxToken<'a> = E1000TxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut buf = vec![0u8; hal::e1000::BUF_SIZE];
        let n = self.hw.receive(&mut buf)?;
        buf.truncate(n);
        Some((FrameRxToken(buf), E1000TxToken(&mut self.hw)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        if self.hw.tx_ready() {
            Some(E1000TxToken(&mut self.hw))
        } else {
            None
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = 1514;
        caps.max_burst_size = Some(1);
        caps.medium = Medium::Ethernet;
        caps
    }
}

/// Static IPv4 configuration for an external interface.
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Config {
    pub addr: [u8; 4],
    pub prefix: u8,
    pub gateway: [u8; 4],
}

/// Acquire an IPv4 lease with DHCPv4 over any `smoltcp` Ethernet device (QEMU slirp,
/// AWS VPC DHCP via ENA). Returns the leased address/prefix/router and the lease's
/// first DNS server (if any). Fails closed after `timeout_ms` virtual milliseconds.
pub fn dhcp_acquire<D: Device>(
    dev: &mut D,
    mac: [u8; 6],
    timeout_ms: i64,
    spin_per_ms: u32,
) -> Result<(Ipv4Config, Option<[u8; 4]>), &'static str> {
    use smoltcp::socket::dhcpv4;
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress(mac))),
        dev,
        Instant::from_millis(0),
    );
    let mut socks = SocketSet::new(vec![]);
    let h = socks.add(dhcpv4::Socket::new());
    for ms in 0..timeout_ms {
        iface.poll(Instant::from_millis(ms), dev, &mut socks);
        if let Some(dhcpv4::Event::Configured(cfg)) = socks.get_mut::<dhcpv4::Socket>(h).poll() {
            let gw = cfg.router.ok_or("DHCP lease without router")?;
            return Ok((
                Ipv4Config {
                    addr: cfg.address.address().octets(),
                    prefix: cfg.address.prefix_len(),
                    gateway: gw.octets(),
                },
                cfg.dns_servers.first().map(|d| d.octets()),
            ));
        }
        for _ in 0..spin_per_ms {
            core::hint::spin_loop();
        }
    }
    Err("DHCP lease timed out")
}

/// Interrupt-driven `http_get` waits (`spin_per_ms == 0`) that halted until an
/// interrupt, and those that could not halt (no armed tick) and busy-polled.
static IRQ_WAIT_WAKES: AtomicU64 = AtomicU64::new(0);
static IRQ_WAIT_SPINS: AtomicU64 = AtomicU64::new(0);

pub fn irq_wait_wakes() -> u64 {
    IRQ_WAIT_WAKES.load(Ordering::Relaxed)
}

pub fn irq_wait_spins() -> u64 {
    IRQ_WAIT_SPINS.load(Ordering::Relaxed)
}

/// Perform a real HTTP/1.0 GET over any `smoltcp` Ethernet device (e1000 in QEMU, ENA on
/// AWS) and return the full response bytes once the server closes the connection.
///
/// `spin_per_ms` busy-wait iterations approximate one millisecond of stack time; the
/// exchange fails closed after `timeout_ms` virtual milliseconds. `spin_per_ms == 0`
/// is interrupt-driven: between polls the CPU halts until the next interrupt (a
/// NIC completion MSI or the scheduler tick) and stack time is the real TSC clock.
pub fn http_get<D: Device>(
    dev: &mut D,
    mac: [u8; 6],
    ip: Ipv4Config,
    server: ([u8; 4], u16),
    host: &str,
    path: &str,
    timeout_ms: i64,
    spin_per_ms: u32,
) -> Result<Vec<u8>, &'static str> {
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress(mac))),
        dev,
        Instant::from_millis(0),
    );
    let [a, b, c, d] = ip.addr;
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), ip.prefix));
    });
    let [g0, g1, g2, g3] = ip.gateway;
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(g0, g1, g2, g3))
        .map_err(|_| "default route table full")?;

    let mut socks = SocketSet::new(vec![]);
    let h = socks.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 16384]),
        tcp::SocketBuffer::new(vec![0; 4096]),
    ));
    let [s0, s1, s2, s3] = server.0;
    socks
        .get_mut::<tcp::Socket>(h)
        .connect(
            iface.context(),
            (Ipv4Address::new(s0, s1, s2, s3), server.1),
            49152 + (hal::rng::rdtsc() as u16 & 0x3fff),
        )
        .map_err(|_| "tcp connect failed")?;

    let mut request = Vec::new();
    for part in [
        "GET ",
        path,
        " HTTP/1.0\r\nHost: ",
        host,
        "\r\nConnection: close\r\n\r\n",
    ] {
        request.extend_from_slice(part.as_bytes());
    }
    let mut sent = 0usize;
    let mut response = Vec::new();
    let mut was_open = false;
    let t0 = hal::rng::rdtsc();
    let mut ms = 0i64;
    while ms < timeout_ms {
        iface.poll(Instant::from_millis(ms), dev, &mut socks);
        let s = socks.get_mut::<tcp::Socket>(h);
        if s.may_send() {
            was_open = true;
            if sent < request.len() {
                sent += s
                    .send_slice(&request[sent..])
                    .map_err(|_| "tcp send failed")?;
            }
        }
        while s.can_recv() {
            s.recv(|buf| {
                response.extend_from_slice(buf);
                (buf.len(), ())
            })
            .map_err(|_| "tcp recv failed")?;
        }
        if was_open && !s.may_recv() && sent == request.len() {
            s.close();
            iface.poll(Instant::from_millis(ms), dev, &mut socks);
            if response.is_empty() {
                return Err("http server closed without a response");
            }
            return Ok(response);
        }
        if !was_open && ms > 0 && s.state() == tcp::State::Closed {
            return Err("tcp connection refused or reset");
        }
        if spin_per_ms == 0 {
            // A completion that interrupted since the last poll is consumed
            // here; only with none pending may the CPU halt (`sti; hlt` is
            // atomic, so a later one still wakes it).
            if hal::trap::take_device_irq() {
                // Consumed a pending completion: poll again without halting.
            } else if hal::trap::idle_until_interrupt() {
                IRQ_WAIT_WAKES.fetch_add(1, Ordering::Relaxed);
            } else {
                IRQ_WAIT_SPINS.fetch_add(1, Ordering::Relaxed);
                core::hint::spin_loop();
            }
            ms = (crate::clock::tsc_to_ns(hal::rng::rdtsc().wrapping_sub(t0)) / 1_000_000) as i64;
        } else {
            for _ in 0..spin_per_ms {
                core::hint::spin_loop();
            }
            ms += 1;
        }
    }
    Err("http exchange timed out")
}

/// Build a minimal recursive DNS A query for `name` with transaction id `id`.
pub fn build_dns_query(id: u16, name: &str) -> Result<Vec<u8>, &'static str> {
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, QDCOUNT=1
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("invalid DNS name");
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]); // root, QTYPE=A, QCLASS=IN
    Ok(q)
}

fn skip_dns_name(m: &[u8], mut i: usize) -> Option<usize> {
    loop {
        let len = *m.get(i)? as usize;
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        i += 1 + len;
    }
}

/// Return the first A record from a DNS response matching transaction `id`.
pub fn parse_dns_a(id: u16, m: &[u8]) -> Result<[u8; 4], &'static str> {
    if m.len() < 12 || m[0..2] != id.to_be_bytes() || m[2] & 0x80 == 0 {
        return Err("not a DNS response for this query");
    }
    if m[3] & 0x0f != 0 {
        return Err("DNS error rcode");
    }
    let qd = u16::from_be_bytes([m[4], m[5]]);
    let an = u16::from_be_bytes([m[6], m[7]]);
    let mut i = 12;
    for _ in 0..qd {
        i = skip_dns_name(m, i).ok_or("truncated DNS question")? + 4;
    }
    for _ in 0..an {
        i = skip_dns_name(m, i).ok_or("truncated DNS answer")?;
        let h = m.get(i..i + 10).ok_or("truncated DNS answer")?;
        let ty = u16::from_be_bytes([h[0], h[1]]);
        let class = u16::from_be_bytes([h[2], h[3]]);
        let rdlen = u16::from_be_bytes([h[8], h[9]]) as usize;
        let rd = m.get(i + 10..i + 10 + rdlen).ok_or("truncated DNS rdata")?;
        if ty == 1 && class == 1 && rdlen == 4 {
            return Ok([rd[0], rd[1], rd[2], rd[3]]);
        }
        i += 10 + rdlen;
    }
    Err("no A record in DNS response")
}

/// Resolve `name` to an IPv4 address with a UDP DNS query to `dns` over any
/// `smoltcp` Ethernet device, resending once per virtual second until `timeout_ms`.
pub fn dns_resolve_a<D: Device>(
    dev: &mut D,
    mac: [u8; 6],
    ip: Ipv4Config,
    dns: [u8; 4],
    name: &str,
    timeout_ms: i64,
    spin_per_ms: u32,
) -> Result<[u8; 4], &'static str> {
    use smoltcp::socket::udp;
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress(mac))),
        dev,
        Instant::from_millis(0),
    );
    let [a, b, c, d] = ip.addr;
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(a, b, c, d), ip.prefix));
    });
    let [g0, g1, g2, g3] = ip.gateway;
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(g0, g1, g2, g3))
        .map_err(|_| "default route table full")?;
    let mut socks = SocketSet::new(vec![]);
    let h = socks.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
    ));
    socks
        .get_mut::<udp::Socket>(h)
        .bind(49152 + (hal::rng::rdtsc() as u16 & 0x3fff))
        .map_err(|_| "udp bind failed")?;
    let id = hal::rng::rdtsc() as u16;
    let query = build_dns_query(id, name)?;
    let [d0, d1, d2, d3] = dns;
    let server = (Ipv4Address::new(d0, d1, d2, d3), 53);
    let mut buf = [0u8; 2048];
    for ms in 0..timeout_ms {
        iface.poll(Instant::from_millis(ms), dev, &mut socks);
        let s = socks.get_mut::<udp::Socket>(h);
        if ms % 1000 == 0 && s.can_send() {
            let _ = s.send_slice(&query, server);
        }
        while let Ok((n, _)) = s.recv_slice(&mut buf) {
            if let Ok(addr) = parse_dns_a(id, &buf[..n]) {
                return Ok(addr);
            }
        }
        for _ in 0..spin_per_ms {
            core::hint::spin_loop();
        }
    }
    Err("DNS lookup timed out")
}

/// Per-process `smoltcp` loopback TCP stack (client + server interfaces wired together
/// so Ring 3 `socket`/`bind`/`listen`/`connect`/`sendto`/`recvfrom` work end-to-end).
pub struct SmolNetStack {
    nic_a: FrameNic,
    nic_b: FrameNic,
    iface_a: Interface,
    iface_b: Interface,
    socks_a: SocketSet<'static>,
    socks_b: SocketSet<'static>,
    tick: i64,
}

impl SmolNetStack {
    pub fn new() -> Self {
        let mut nic_a = FrameNic::new();
        let mut nic_b = FrameNic::new();
        let mut iface_a = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                0x02, 0, 0, 0, 0, 1,
            ]))),
            &mut nic_a,
            Instant::from_millis(0),
        );
        iface_a.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8));
        });
        let mut iface_b = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                0x02, 0, 0, 0, 0, 2,
            ]))),
            &mut nic_b,
            Instant::from_millis(0),
        );
        iface_b.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(127, 0, 0, 2), 8));
        });
        Self {
            nic_a,
            nic_b,
            iface_a,
            iface_b,
            socks_a: SocketSet::new(vec![]),
            socks_b: SocketSet::new(vec![]),
            tick: 0,
        }
    }

    pub fn poll(&mut self) {
        for _ in 0..8 {
            self.tick += 1;
            let now = Instant::from_millis(self.tick * 5);
            self.iface_a.poll(now, &mut self.nic_a, &mut self.socks_a);
            while let Some(f) = self.nic_a.pop_tx() {
                self.nic_b.push_rx(f);
            }
            self.iface_b.poll(now, &mut self.nic_b, &mut self.socks_b);
            while let Some(f) = self.nic_b.pop_tx() {
                self.nic_a.push_rx(f);
            }
        }
    }

    pub fn open_tcp_pair(
        &mut self,
        port: u16,
    ) -> (smoltcp::iface::SocketHandle, smoltcp::iface::SocketHandle) {
        let hs = self.socks_b.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 2048]),
            tcp::SocketBuffer::new(vec![0; 2048]),
        ));
        let hc = self.socks_a.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 2048]),
            tcp::SocketBuffer::new(vec![0; 2048]),
        ));
        let _ = self.socks_b.get_mut::<tcp::Socket>(hs).listen(port);
        let _ = self.socks_a.get_mut::<tcp::Socket>(hc).connect(
            self.iface_a.context(),
            (Ipv4Address::new(127, 0, 0, 2), port),
            40000 + (port & 0x0fff),
        );
        self.poll();
        (hc, hs)
    }

    pub fn send(&mut self, h: smoltcp::iface::SocketHandle, data: &[u8]) -> usize {
        let n = self
            .socks_a
            .get_mut::<tcp::Socket>(h)
            .send_slice(data)
            .unwrap_or(0);
        self.poll();
        n
    }

    pub fn recv(&mut self, h: smoltcp::iface::SocketHandle, out: &mut [u8]) -> usize {
        self.poll();
        self.socks_b
            .get_mut::<tcp::Socket>(h)
            .recv_slice(out)
            .unwrap_or(0)
    }
}

/// Live `smoltcp` self-test: full RFC-compliant TCP 3-way handshake (SYN -> SYN-ACK -> ACK)
/// and payload send/recv between a client and server interface over raw Ethernet frames.
pub fn tcp_roundtrip_selftest() -> Result<(), &'static str> {
    let mut nic_c = FrameNic::new();
    let mut nic_s = FrameNic::new();

    let mut iface_c = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0, 0, 0, 0, 1,
        ]))),
        &mut nic_c,
        Instant::from_millis(0),
    );
    iface_c.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 2), 24)).unwrap();
    });

    let mut iface_s = Interface::new(
        Config::new(HardwareAddress::Ethernet(EthernetAddress([
            0x02, 0, 0, 0, 0, 2,
        ]))),
        &mut nic_s,
        Instant::from_millis(0),
    );
    iface_s.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24)).unwrap();
    });

    let mut socks_c = SocketSet::new(vec![]);
    let mut socks_s = SocketSet::new(vec![]);

    let h_c = socks_c.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    ));
    let h_s = socks_s.add(tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 1024]),
        tcp::SocketBuffer::new(vec![0; 1024]),
    ));

    socks_s
        .get_mut::<tcp::Socket>(h_s)
        .listen(8080)
        .map_err(|_| "tcp listen failed")?;
    socks_c
        .get_mut::<tcp::Socket>(h_c)
        .connect(
            iface_c.context(),
            (Ipv4Address::new(10, 0, 0, 1), 8080),
            40000,
        )
        .map_err(|_| "tcp connect failed")?;

    let mut sent = false;
    let mut received = Vec::new();
    for tick in 0..32i64 {
        let now = Instant::from_millis(tick * 10);
        iface_c.poll(now, &mut nic_c, &mut socks_c);
        while let Some(f) = nic_c.pop_tx() {
            nic_s.push_rx(f);
        }
        iface_s.poll(now, &mut nic_s, &mut socks_s);
        while let Some(f) = nic_s.pop_tx() {
            nic_c.push_rx(f);
        }

        let sc = socks_c.get_mut::<tcp::Socket>(h_c);
        if !sent && sc.can_send() {
            sc.send_slice(b"hello-smoltcp-on-rust-kernel")
                .map_err(|_| "tcp send failed")?;
            sent = true;
        }
        let ss = socks_s.get_mut::<tcp::Socket>(h_s);
        if ss.can_recv() {
            let _ = ss.recv(|buf| {
                received.extend_from_slice(buf);
                (buf.len(), ())
            });
            if received == b"hello-smoltcp-on-rust-kernel" {
                return Ok(());
            }
        }
    }
    Err("smoltcp TCP roundtrip did not complete")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_and_compressed_a_answer_roundtrip() {
        let q = build_dns_query(0xbeef, "checkip.amazonaws.com").unwrap();
        assert_eq!(&q[..4], &[0xbe, 0xef, 0x01, 0x00]);
        assert_eq!(q[12], 7);
        assert_eq!(&q[q.len() - 5..], &[0, 0, 1, 0, 1]);
        assert!(build_dns_query(1, "a..b").is_err());
        // Response: echo question, CNAME answer then A answer (both name-compressed).
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x80;
        r[7] = 2;
        r.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 3, 4, 5, 6]);
        assert_eq!(parse_dns_a(0xbeef, &r), Ok([3, 4, 5, 6]));
        assert!(parse_dns_a(0xbeee, &r).is_err());
        assert!(parse_dns_a(0xbeef, &r[..r.len() - 2]).is_err());
        r[3] = 0x83; // NXDOMAIN
        assert!(parse_dns_a(0xbeef, &r).is_err());
    }

    /// Device whose far side is a full smoltcp HTTP server (10.0.2.2:18080), so
    /// `http_get` runs its real ARP + TCP + HTTP state machine end-to-end on the host.
    struct HttpPeerDev {
        server_nic: FrameNic,
        iface: Interface,
        socks: SocketSet<'static>,
        h: smoltcp::iface::SocketHandle,
        tick: i64,
        served: bool,
    }

    impl HttpPeerDev {
        fn new() -> Self {
            let mut server_nic = FrameNic::new();
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ethernet(EthernetAddress([
                    2, 0, 0, 0, 0, 9,
                ]))),
                &mut server_nic,
                Instant::from_millis(0),
            );
            iface.update_ip_addrs(|a| {
                a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24)).unwrap();
            });
            let mut socks = SocketSet::new(vec![]);
            let h = socks.add(tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; 4096]),
                tcp::SocketBuffer::new(vec![0; 4096]),
            ));
            socks.get_mut::<tcp::Socket>(h).listen(18080).unwrap();
            Self {
                server_nic,
                iface,
                socks,
                h,
                tick: 0,
                served: false,
            }
        }

        fn step(&mut self) {
            self.tick += 1;
            let now = Instant::from_millis(self.tick);
            self.iface.poll(now, &mut self.server_nic, &mut self.socks);
            let s = self.socks.get_mut::<tcp::Socket>(self.h);
            let mut req = Vec::new();
            while s.can_recv() {
                s.recv(|b| {
                    req.extend_from_slice(b);
                    (b.len(), ())
                })
                .unwrap();
            }
            if !self.served && req.starts_with(b"GET /probe HTTP/1.0\r\n") {
                s.send_slice(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nnonce")
                    .unwrap();
                s.close();
                self.served = true;
            }
            self.iface.poll(now, &mut self.server_nic, &mut self.socks);
        }
    }

    struct PeerTx<'a>(&'a mut FrameNic);
    impl<'a> TxToken for PeerTx<'a> {
        fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
            let mut buf = vec![0u8; len];
            let r = f(&mut buf);
            self.0.push_rx(buf);
            r
        }
    }

    impl Device for HttpPeerDev {
        type RxToken<'a> = FrameRxToken;
        type TxToken<'a> = PeerTx<'a>;
        fn receive(&mut self, _t: Instant) -> Option<(FrameRxToken, PeerTx<'_>)> {
            self.step();
            let f = self.server_nic.pop_tx()?;
            Some((FrameRxToken(f), PeerTx(&mut self.server_nic)))
        }
        fn transmit(&mut self, _t: Instant) -> Option<PeerTx<'_>> {
            Some(PeerTx(&mut self.server_nic))
        }
        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.max_transmission_unit = 1514;
            caps.medium = Medium::Ethernet;
            caps
        }
    }

    #[test]
    fn http_get_full_exchange_against_smoltcp_server() {
        let mut dev = HttpPeerDev::new();
        let cfg = Ipv4Config {
            addr: [10, 0, 2, 15],
            prefix: 24,
            gateway: [10, 0, 2, 2],
        };
        let resp = http_get(
            &mut dev,
            [2, 0, 0, 0, 0, 1],
            cfg,
            ([10, 0, 2, 2], 18080),
            "h",
            "/probe",
            5000,
            0,
        )
        .expect("http_get");
        assert!(resp.starts_with(b"HTTP/1.0 200 OK\r\n"));
        assert!(resp.ends_with(b"\r\n\r\nnonce"));
    }

    #[test]
    fn http_get_times_out_without_peer() {
        let mut nic = FrameNic::new();
        let cfg = Ipv4Config {
            addr: [10, 0, 2, 15],
            prefix: 24,
            gateway: [10, 0, 2, 2],
        };
        assert_eq!(
            http_get(
                &mut nic,
                [2, 0, 0, 0, 0, 1],
                cfg,
                ([10, 0, 2, 2], 1),
                "h",
                "/",
                200,
                0
            ),
            Err("http exchange timed out")
        );
    }

    #[test]
    fn smoltcp_full_tcp_handshake_and_payload_roundtrip() {
        tcp_roundtrip_selftest().expect("smoltcp TCP roundtrip failed");
    }

    #[test]
    fn smol_net_stack_open_send_recv_roundtrip() {
        let mut stack = SmolNetStack::new();
        let (hc, hs) = stack.open_tcp_pair(9000);
        assert_eq!(stack.send(hc, b"ping-smol"), 9);
        let mut buf = [0u8; 32];
        let n = stack.recv(hs, &mut buf);
        assert_eq!(&buf[..n], b"ping-smol");
    }
}
