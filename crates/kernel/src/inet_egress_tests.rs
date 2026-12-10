//! Wire-level egress grant enforcement.
//!
//! Every IPv4 frame the stack hands to the external NIC must carry an exact
//! `(IP protocol, destination address, destination port)` tuple from the
//! namespace's `EgressPolicy`. This drives every tenant send entry point
//! (UDP `sendto` unconnected, UDP `connect` + `send`, connected UDP `sendto`
//! to another endpoint, TCP `connect`, TCP `send` on a connected socket)
//! over a destination grid that includes IMDS, an on-link peer, the gateway
//! and off-link hosts, and checks the frames actually emitted. A gateway peer
//! answers ARP and TCP so granted flows really reach the wire (non-vacuity).
use super::*;
use crate::smol_net::{FrameNic, Ipv4Config};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr};

const GW: [u8; 4] = [10, 0, 2, 2];
const GRANTS: [(i32, [u8; 4], u16); 3] =
    [(17, GW, 53), (6, GW, 18080), (17, [93, 184, 216, 34], 443)];
const ADDRS: [[u8; 4]; 6] = [
    GW,
    [10, 0, 2, 3],
    [93, 184, 216, 34],
    [169, 254, 169, 254],
    [8, 8, 8, 8],
    [10, 0, 2, 255],
];
const PORTS: [u16; 4] = [53, 80, 443, 18080];

/// `(proto, dst, dport)` of an Ethernet/IPv4 TCP or UDP frame.
fn tuple(f: &[u8]) -> Option<(i32, [u8; 4], u16)> {
    if f.len() < 34 || f[12..14] != [0x08, 0x00] {
        return None;
    }
    let ihl = (f[14] & 0xf) as usize * 4;
    let proto = f[23] as i32;
    let dst = [f[30], f[31], f[32], f[33]];
    let l4 = 14 + ihl;
    let port = u16::from_be_bytes([*f.get(l4 + 2)?, *f.get(l4 + 3)?]);
    Some((proto, dst, port))
}

struct Gateway {
    nic: FrameNic,
    iface: Interface,
    set: SocketSet<'static>,
}

impl Gateway {
    fn new() -> Self {
        let mut nic = FrameNic::new();
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ethernet(EthernetAddress([
                2, 0, 0, 0, 0, 9,
            ]))),
            &mut nic,
            Instant::from_millis(0),
        );
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(10, 0, 2, 2), 24));
        });
        let mut set = SocketSet::new(Vec::new());
        let h = set.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 4096]),
            tcp::SocketBuffer::new(vec![0; 4096]),
        ));
        set.get_mut::<tcp::Socket>(h).listen(18080).unwrap();
        Self { nic, iface, set }
    }
}

/// Move frames both ways for `ms` milliseconds, returning every frame the
/// tenant stack emitted and asserting each IPv4 frame is granted.
fn run(st: &mut Stack, gw: &mut Gateway, start: u64, ms: u64, seen: &mut Vec<(i32, [u8; 4], u16)>) {
    for t in start..start + ms {
        st.poll(t);
        while let Some(f) = st.ext_frames().pop_tx() {
            if let Some(tu) = tuple(&f) {
                assert!(GRANTS.contains(&tu), "ungranted egress {tu:?}");
                seen.push(tu);
            }
            gw.nic.push_rx(f);
        }
        gw.iface
            .poll(Instant::from_millis(t as i64), &mut gw.nic, &mut gw.set);
        while let Some(f) = gw.nic.pop_tx() {
            st.ext_frames().push_rx(f);
        }
    }
}

fn stack(grants: &[(i32, [u8; 4], u16)]) -> Stack {
    let mut st = Stack::with_policy(0, EgressPolicy::only(grants.iter().copied()));
    st.attach_ext(
        ExtNic::Frames(FrameNic::new()),
        [2, 0, 0, 0, 0, 1],
        Ipv4Config {
            addr: [10, 0, 2, 15],
            prefix: 24,
            gateway: GW,
        },
    );
    st
}

#[test]
fn every_send_path_emits_only_granted_tuples() {
    let mut st = stack(&GRANTS);
    let mut gw = Gateway::new();
    let mut seen = Vec::new();
    let mut t = 1;
    for a in ADDRS {
        for p in PORTS {
            let ep = IpEndpoint::new(IpAddress::Ipv4(a.into()), p);
            let udp_ok = GRANTS.contains(&(17, a, p));
            let tcp_ok = GRANTS.contains(&(6, a, p));
            // UDP sendto on a fresh socket.
            let r = st.send(&mut Sock::new(Kind::Dgram), b"u", Some(ep));
            assert_eq!(r.is_ok(), udp_ok, "{ep} sendto {r:?}");
            // UDP connect then send.
            let mut u = Sock::new(Kind::Dgram);
            if st.connect(&mut u, ep).is_ok() {
                assert!(udp_ok);
                st.send(&mut u, b"c", None).unwrap();
                // Connected socket redirected to every other grid endpoint.
                for b in ADDRS {
                    for q in PORTS {
                        let other = IpEndpoint::new(IpAddress::Ipv4(b.into()), q);
                        let _ = st.send(&mut u, b"o", Some(other));
                    }
                }
            } else {
                assert!(!udp_ok);
            }
            // TCP connect, then send once (if) established.
            let mut c = Sock::new(Kind::Stream);
            c.nonblocking = true;
            let r = st.connect(&mut c, ep);
            assert_eq!(
                r != Err(EACCES) && r != Err(ENETUNREACH),
                tcp_ok,
                "{ep} connect {r:?}"
            );
            run(&mut st, &mut gw, t, 40, &mut seen);
            t += 40;
            if tcp_ok {
                let _ = st.connect(&mut c, ep);
                assert_eq!(st.send(&mut c, b"ping", None), Ok(4));
                run(&mut st, &mut gw, t, 40, &mut seen);
                t += 40;
            } else {
                assert!(st.send(&mut c, b"x", None).is_err());
            }
            st.close(&mut u);
            st.close(&mut c);
            run(&mut st, &mut gw, t, 5, &mut seen);
            t += 5;
        }
    }
    // Non-vacuity: every grant actually reached the wire.
    for g in GRANTS {
        assert!(seen.contains(&g), "granted {g:?} never emitted");
    }
}

#[test]
fn empty_policy_emits_no_ip_frames() {
    let mut st = stack(&[]);
    let mut gw = Gateway::new();
    let mut seen = Vec::new();
    for a in ADDRS {
        for p in PORTS {
            let ep = IpEndpoint::new(IpAddress::Ipv4(a.into()), p);
            assert!(
                st.send(&mut Sock::new(Kind::Dgram), b"u", Some(ep))
                    .is_err()
            );
            assert!(st.connect(&mut Sock::new(Kind::Dgram), ep).is_err());
            let mut c = Sock::new(Kind::Stream);
            c.nonblocking = true;
            assert!(matches!(st.connect(&mut c, ep), Err(EACCES | ENETUNREACH)));
        }
    }
    run(&mut st, &mut gw, 1, 50, &mut seen);
    assert!(seen.is_empty());
}
