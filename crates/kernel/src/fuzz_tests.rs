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

#[test]
fn fuzz_ustar_mount_never_panics_and_stays_in_quota() {
    use crate::tarfs;
    let mut rng = FuzzRng::new(0x7A20_0001);
    let seed = tarfs::build_ustar(&[("bin/sh", b"#!x"), ("a/b/c.txt", b"hello world")]);
    for iter in 0..2_000 {
        let mut tar = seed.clone();
        // Mutate a few bytes, biased towards header fields.
        for _ in 0..1 + (rng.next_u64() % 8) {
            let i = if iter % 2 == 0 {
                (rng.next_u64() as usize) % 512
            } else {
                (rng.next_u64() as usize) % tar.len()
            };
            tar[i] = rng.next_u64() as u8;
        }
        let cut = (rng.next_u64() as usize) % (tar.len() + 1);
        let mut vfs = CowVfs::new(4096);
        let _ = tarfs::mount_tar(&mut vfs, &tar[..cut]);
        assert!(vfs.delta_bytes() <= 4096);
        let mut vfs = CowVfs::new(4096);
        let n = tar.len().div_ceil(512);
        let _ = tarfs::mount_tar_from_nvme(
            |lba, s| {
                let o = lba as usize * 512;
                let e = (o + 512).min(tar.len());
                s.fill(0);
                s[..e - o].copy_from_slice(&tar[o..e]);
                Ok(())
            },
            0,
            n,
            &mut vfs,
        );
    }
}

#[test]
fn fuzz_snapshot_image_decode_never_panics() {
    use crate::snapshot_image::SnapImage;
    let mut rng = FuzzRng::new(0x5A4D_0003);
    let mut buf = [0u8; 512];
    for iter in 0..4_000 {
        let len = (rng.next_u64() as usize) % buf.len();
        rng.fill_bytes(&mut buf[..len]);
        if iter % 2 == 0 && len >= 8 {
            buf[..8].copy_from_slice(b"RKSNAP\0\x03");
            // Small counts so the body parser is reached.
            for b in buf[8..len.min(64)].iter_mut() {
                *b &= 0x03;
            }
        }
        let _ = SnapImage::decode(&buf[..len]);
    }
}

/// Regression (P3.1): a program header table placed at the very top of the
/// address space used to overflow `off + 8` in `phdr_vaddr` / the loader.
#[test]
fn elf_phdr_offset_at_usize_max_is_rejected_not_panicking() {
    let mut img = [0u8; 128];
    img[..6].copy_from_slice(b"\x7fELF\x02\x01");
    img[16] = 2; // ET_EXEC
    img[18] = 62; // x86_64
    img[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    img[32..40].copy_from_slice(&(u64::MAX - 4).to_le_bytes()); // e_phoff
    img[54] = 56;
    img[56] = 1;
    assert!(elf::load_elf64(&img[..]).is_err());
    assert_eq!(elf::parse_interp(&img[..]), None);
    for phoff in [u64::MAX - 60, u64::MAX - 20, u64::MAX] {
        assert!(elf::read_load_phdr(&img[..], phoff as usize, 56, 0, 0).is_err());
    }
    let _ = elf::phdr_vaddr(&img[..], (u64::MAX - 4) as usize, 56, 1, 0);
}

#[test]
fn fuzz_elf_structured_phdrs_never_panic() {
    let mut rng = FuzzRng::new(0xE1F6_4002);
    let mut img = [0u8; 256];
    for _ in 0..4_000 {
        rng.fill_bytes(&mut img);
        img[..6].copy_from_slice(b"\x7fELF\x02\x01");
        img[16] = 2 + (rng.next_u64() % 2) as u8;
        img[17] = 0;
        img[18..20].copy_from_slice(&62u16.to_le_bytes());
        img[32..40].copy_from_slice(&64u64.to_le_bytes());
        img[54..56].copy_from_slice(&56u16.to_le_bytes());
        img[56..58].copy_from_slice(&(1 + rng.next_u64() % 3).to_le_bytes()[..2]);
        let ph = elf::parse_ehdr(&img[..]);
        if let Ok(h) = ph {
            for i in 0..h.phnum {
                if let Ok(Some(p)) =
                    elf::read_load_phdr(&img[..], h.phoff, h.phentsize, i, h.load_bias)
                {
                    assert!(p.p_offset + p.p_filesz <= img.len());
                    assert!(p.p_filesz as u64 <= p.p_memsz);
                }
            }
        }
        let _ = elf::parse_interp(&img[..]);
    }
}

/// P3.1 dispatch-fuzzer finding (timeout-2371ccb5): `madvise` over a huge
/// unmapped range walked it one 4 KiB page at a time (~2^35 iterations for
/// 128 TiB), a tenant-triggerable kernel hang. Absent page-table subtrees are
/// now skipped in one step; the call returns ENOMEM (unmapped) immediately.
#[test]
fn madvise_huge_unmapped_range_returns_enomem_without_spinning() {
    let mut proc = ProcessContext::new(7, CowVfs::new(4096));
    let t = std::time::Instant::now();
    for advice in [4u64, 0, 3] {
        let args = SyscallArgs {
            nr: 28,
            a1: 0xf3_0000_0000,
            a2: 0x5100_0000_3500,
            a3: advice,
            a4: 0,
            a5: 0,
            a6: 0,
        };
        assert!(matches!(proc.dispatch(args), SyscallAction::Return(-12)));
    }
    assert!(t.elapsed() < std::time::Duration::from_secs(1));
}

/// Replay a `dispatch` fuzz input exactly as `fuzz_api::dispatch` does.
fn replay_dispatch(data: &[u8]) {
    let mut proc = ProcessContext::new(7, CowVfs::new(1 << 16));
    let w = |c: &[u8], i: usize| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap());
    for c in data.chunks_exact(56).take(64) {
        let nr = w(c, 0) % 512;
        if nr == 60 || nr == 231 {
            continue;
        }
        let _ = proc.dispatch(SyscallArgs {
            nr,
            a1: w(c, 1),
            a2: w(c, 2),
            a3: w(c, 3),
            a4: w(c, 4),
            a5: w(c, 5),
            a6: w(c, 6),
        });
    }
}

/// P3.1 regression (4 h seeded dispatch fuzz, timeout-466ebe4a): a shared
/// read-only file fault that missed the cache at the frame limit called the
/// reclaiming allocator with the cache spinlock held, and the sweep re-locked
/// it: a self-deadlock (kernel hang) instead of reclaim or `-ENOMEM`/SIGBUS.
#[test]
fn regress_dispatch_shared_ro_reclaim_no_self_deadlock() {
    replay_dispatch(include_bytes!(
        "../fuzz/regressions/dispatch/timeout-466ebe4ab0846184a4a17af76588d42e1cf14e52"
    ));
}

/// P3.1 regression (dispatch fuzz timeouts 61e111dd, 45631131): `mremap`
/// of a huge unmapped range walked it page by page for seconds. Linux
/// returns `-EFAULT` when the old range is not mapped.
#[test]
fn regress_mremap_unmapped_range_is_efault_not_a_page_walk() {
    let mut proc = ProcessContext::new(7, CowVfs::new(4096));
    let args = SyscallArgs {
        nr: 25,
        a1: 0x1000_0000,
        a2: 1 << 40,
        a3: 1 << 41,
        a4: 1,
        a5: 0,
        a6: 0,
    };
    assert!(matches!(proc.dispatch(args), SyscallAction::Return(-14)));
    for a in [
        &include_bytes!(
            "../fuzz/regressions/dispatch/timeout-61e111dd35dfe613143be5ea7bffcdc5fee9b1f1"
        )[..],
        &include_bytes!(
            "../fuzz/regressions/dispatch/timeout-45631131a36ae1cc5e6c37c646e2bddcff64d0ed"
        )[..],
    ] {
        replay_dispatch(a);
    }
}

/// P3.1 regression (4 h dispatch fuzz crashes 3ddb2d41, f599697b): a file
/// `mmap` at an offset near `u64::MAX` overflowed `file_off + len` in the
/// fault path (newfstatat/openat reading a path from it panicked). Linux
/// returns `-EOVERFLOW` for a mapping that ends past `MAX_LFS_FILESIZE`.
#[test]
fn regress_mmap_offset_overflow_is_eoverflow_not_a_fault_panic() {
    let mut proc = ProcessContext::new(7, CowVfs::new(4096));
    let args = SyscallArgs {
        nr: 9,
        a1: 0,
        a2: 4096,
        a3: 1,
        a4: 2,
        a5: 0,
        a6: u64::MAX & !0xfff,
    };
    assert!(matches!(proc.dispatch(args), SyscallAction::Return(-75)));
    for a in [
        &include_bytes!(
            "../fuzz/regressions/dispatch/crash-3ddb2d4196324b2cc86145b08a347fe7df971222"
        )[..],
        &include_bytes!(
            "../fuzz/regressions/dispatch/crash-f599697b6b30147d32f856298ab8c35990ffbc07"
        )[..],
    ] {
        replay_dispatch(a);
    }
}
