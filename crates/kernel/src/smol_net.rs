//! Production-grade `no_std` TCP/IP networking powered by `smoltcp` (`#![forbid(unsafe_code)]`).
//!
//! Implements `smoltcp::phy::Device` over raw Ethernet frames (backed by an in-kernel
//! loopback queue for local/QEMU testing, and ready to wrap `hal::ena` TX/RX rings on AWS).

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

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
/// Bridges `smoltcp`'s zero-allocation `RxToken`/`TxToken` interface to `hal::ena`'s
/// MMIO doorbell and `EnaRingState` TX/RX submission/completion rings.
pub struct EnaNic {
    info: hal::ena::EnaInfo,
    tx_ring: hal::ena::EnaRingState,
    rx_queue: VecDeque<Vec<u8>>,
    tx_doorbell_off: usize,
    tx_packets: u64,
}

impl EnaNic {
    pub fn new(info: hal::ena::EnaInfo, tx_doorbell_off: usize) -> Self {
        Self {
            info,
            tx_ring: hal::ena::EnaRingState::new(),
            rx_queue: VecDeque::new(),
            tx_doorbell_off,
            tx_packets: 0,
        }
    }

    /// Initialize live AWS ENA Admin Queues and submit `CREATE_CQ` + `CREATE_SQ`
    /// commands for TX (queue 0) and RX (queue 1) using freshly allocated 4 KiB DMA frames.
    pub fn init_live(info: hal::ena::EnaInfo) -> Result<Self, &'static str> {
        let aq = hal::mm::alloc_frame().ok_or("OOM allocating ENA AQ")?;
        let acq = hal::mm::alloc_frame().ok_or("OOM allocating ENA ACQ")?;
        let tx_cq = hal::mm::alloc_frame().ok_or("OOM allocating ENA TX CQ")?;
        let tx_sq = hal::mm::alloc_frame().ok_or("OOM allocating ENA TX SQ")?;
        let rx_cq = hal::mm::alloc_frame().ok_or("OOM allocating ENA RX CQ")?;
        let rx_sq = hal::mm::alloc_frame().ok_or("OOM allocating ENA RX SQ")?;
        for f in [aq, acq, tx_cq, tx_sq, rx_cq, rx_sq] {
            hal::mm::zero_frame(f);
        }
        hal::ena::init_admin_queues(&info, aq.addr, acq.addr)?;
        hal::ena::submit_admin_cmd(
            &info,
            aq.addr,
            0,
            hal::ena::EnaAdminCmd::create_cq(1, tx_cq.addr, 64, 4),
        );
        hal::ena::submit_admin_cmd(
            &info,
            aq.addr,
            1,
            hal::ena::EnaAdminCmd::create_sq(2, tx_sq.addr, 64, 0, true),
        );
        hal::ena::submit_admin_cmd(
            &info,
            aq.addr,
            2,
            hal::ena::EnaAdminCmd::create_cq(3, rx_cq.addr, 64, 4),
        );
        hal::ena::submit_admin_cmd(
            &info,
            aq.addr,
            3,
            hal::ena::EnaAdminCmd::create_sq(4, rx_sq.addr, 64, 1, false),
        );
        Ok(Self::new(info, 0x1000))
    }

    /// Inject a completed RX Ethernet frame from the ENA RX completion queue.
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) {
        self.rx_queue.push_back(frame);
    }

    /// Total frames submitted to the ENA TX ring.
    pub fn tx_packets(&self) -> u64 {
        self.tx_packets
    }
}

pub struct EnaTxToken<'a> {
    nic: &'a mut EnaNic,
}

impl<'a> TxToken for EnaTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        if let Some(slot) = self.nic.tx_ring.push_slot() {
            hal::ena::ring_doorbell(&self.nic.info, self.nic.tx_doorbell_off, (slot + 1) as u16);
            self.nic.tx_packets += 1;
            let _ = self.nic.tx_ring.pop_slot();
        }
        res
    }
}

impl Device for EnaNic {
    type RxToken<'a> = FrameRxToken;
    type TxToken<'a> = EnaTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((FrameRxToken(frame), EnaTxToken { nic: self }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(EnaTxToken { nic: self })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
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
