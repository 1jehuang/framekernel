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
}
