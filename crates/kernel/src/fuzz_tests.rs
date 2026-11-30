//! Deterministic property-fuzzing suite sanity-checking formal proofs against real code.
//!
//! Runs thousands of adversarial randomized inputs on every `justrust test -p kernel --lib`
//! across the 4 primary untrusted-input boundaries:
//!   1. ELF64 loader & `PT_INTERP` parser
//!   2. Linux x86_64 syscall dispatcher & `DENIED_SYSCALLS` policy
//!   3. CoW VFS path normalization, quota accounting, and snapshot/rollback
//!   4. Network packet parsers (Ethernet/IPv4/UDP + RFC 1071 checksum)

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use hal::syscall::{SyscallAction, SyscallArgs};

use crate::elf;
use crate::linux_abi::ProcessContext;
use crate::net;
use crate::syscall_policy::DENIED_SYSCALLS;
use crate::vfs::CowVfs;

/// Fast deterministic SplitMix64 PRNG for reproducible fuzzing.
struct FuzzRng(u64);

impl FuzzRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn fuzz_elf64_parse_interp_and_loader_never_panic() {
    let mut rng = FuzzRng::new(0xE1F6_4001);
    let mut buf = [0u8; 256];
    for iter in 0..2_000 {
        let len = (rng.next_u64() as usize) % buf.len();
        rng.fill_bytes(&mut buf[..len]);
        // Half the time, inject valid ELF64 magic to reach deep header/phdr parsing.
        if iter % 2 == 0 && len >= 6 {
            buf[0..4].copy_from_slice(b"\x7fELF");
            buf[4] = 2; // ELF64
            buf[5] = 1; // Little-endian
        }
        let _ = elf::parse_interp(&buf[..len]);
        let _ = elf::load_elf64(&buf[..len]);
    }
}

#[test]
fn fuzz_syscall_dispatch_never_panics_and_enforces_deny_list() {
    let mut rng = FuzzRng::new(0x515C_A110);
    let mut proc = ProcessContext::new(7, CowVfs::new(4096));

    // 1. Exhaustively fuzz every denied syscall with random arguments.
    for &nr in DENIED_SYSCALLS {
        for _ in 0..16 {
            let args = SyscallArgs {
                nr,
                a1: rng.next_u64(),
                a2: rng.next_u64(),
                a3: rng.next_u64(),
                a4: rng.next_u64(),
                a5: rng.next_u64(),
                a6: rng.next_u64(),
            };
            assert!(
                matches!(proc.dispatch(args), SyscallAction::Return(-38)),
                "denied syscall {nr} must always return -ENOSYS"
            );
        }
    }

    // 2. Fuzz 3,000 random syscall numbers & arguments (avoiding exit/exit_group).
    for _ in 0..3_000 {
        let nr = rng.next_u64() % 450;
        if nr == 60 || nr == 231 {
            continue;
        }
        let args = SyscallArgs {
            nr,
            a1: rng.next_u64(),
            a2: rng.next_u64(),
            a3: rng.next_u64(),
            a4: rng.next_u64(),
            a5: rng.next_u64(),
            a6: rng.next_u64(),
        };
        let _ = proc.dispatch(args);
    }
}

#[test]
fn fuzz_cow_vfs_containment_quota_and_rollback() {
    let mut rng = FuzzRng::new(0xCF50_0001);
    const QUOTA: usize = 512;
    let mut vfs = CowVfs::new(QUOTA);
    let initial_snap = vfs.snapshot();

    let paths = [
        "/workspace/a.txt",
        "/workspace/b.txt",
        "../../etc/passwd",
        "/workspace/../../root/secret",
        "///workspace//./../workspace/c.txt",
        "../a/../b/c",
    ];

    for _ in 0..2_000 {
        let p = paths[(rng.next_u64() as usize) % paths.len()];
        if let Ok(norm) = CowVfs::normalize_path("/workspace", p) {
            assert!(norm.starts_with('/'));
            assert!(!norm.contains(".."));
        }
        match rng.next_u64() % 5 {
            0 => {
                let sz = (rng.next_u64() as usize) % 200;
                let mut data = Vec::with_capacity(sz);
                data.resize(sz, (rng.next_u64() & 0xff) as u8);
                let _ = vfs.write_file("/workspace", p, &data);
            }
            1 => {
                let _ = vfs.read_file("/workspace", p);
            }
            2 => {
                let _ = vfs.unlink("/workspace", p);
            }
            3 => {
                let mut child = vfs.fork();
                let _ = child.write_file("/workspace", "forked.txt", b"x");
            }
            _ => {
                vfs.rollback(&initial_snap);
            }
        }
        assert!(
            vfs.delta_bytes() <= QUOTA,
            "VFS delta {} exceeded quota {}",
            vfs.delta_bytes(),
            QUOTA
        );
    }
}

#[test]
fn fuzz_net_parsers_never_panic() {
    let mut rng = FuzzRng::new(0x4E45_5400);
    let mut pkt = [0u8; 256];
    for _ in 0..2_000 {
        let len = (rng.next_u64() as usize) % pkt.len();
        rng.fill_bytes(&mut pkt[..len]);
        let _ = net::internet_checksum(&pkt[..len]);
        let _ = net::parse_udp_frame(&pkt[..len]);
    }
    let _ = String::from("fuzz-complete");
}
