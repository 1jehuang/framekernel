//! Entry points for the cargo-fuzz targets in `crates/kernel/fuzz` (P3.1).
//! Compiled only under `--cfg fuzzing`. Each entry must never panic on any
//! input; a panic is a kernel crash and a bug.

use crate::vfs::CowVfs;

/// ELF header, program headers and `PT_INTERP` (the parsing half of
/// `load_elf64`; mapping needs real page tables).
pub fn elf(data: &[u8]) {
    let _ = crate::elf::parse_interp(data);
    if let Ok(h) = crate::elf::parse_ehdr(data) {
        for i in 0..h.phnum {
            if let Ok(Some(p)) =
                crate::elf::read_load_phdr(data, h.phoff, h.phentsize, i, h.load_bias)
            {
                assert!(p.p_offset + p.p_filesz <= data.len());
                assert!(p.p_filesz as u64 <= p.p_memsz);
            }
        }
        let _ = crate::elf::phdr_vaddr(data, h.phoff, h.phentsize, h.phnum, h.load_bias);
    }
}

/// USTAR rootfs import, in memory and through the sector reader.
pub fn tar(data: &[u8]) {
    const QUOTA: usize = 1 << 20;
    let mut vfs = CowVfs::new(QUOTA);
    let _ = crate::tarfs::mount_tar(&mut vfs, data);
    assert!(vfs.delta_bytes() <= QUOTA);
    let mut vfs = CowVfs::new(QUOTA);
    let _ = crate::tarfs::mount_tar_from_nvme(
        |lba, s| {
            let o = (lba as usize).saturating_mul(512);
            let e = o.saturating_add(512).min(data.len());
            s.fill(0);
            if o < e {
                s[..e - o].copy_from_slice(&data[o..e]);
            }
            Ok(())
        },
        0,
        data.len().div_ceil(512),
        &mut vfs,
    );
}

/// Snapshot image decoder; a decoded image must re-decode after re-encoding.
pub fn snapshot_image(data: &[u8]) {
    if let Ok(img) = crate::snapshot_image::SnapImage::decode(data) {
        assert!(crate::snapshot_image::SnapImage::decode(&img.encode()).is_ok());
    }
}

/// `.rk-index` (M24b lazy rootfs) parsing and mounting. The trailing
/// sha256 is recomputed so the fuzzer reaches the entry decoder; a corrupt
/// checksum is covered by the parser's own tests.
pub fn rk_index(data: &[u8]) {
    use sha2::{Digest, Sha256};
    let mut hdr = [0u8; 512];
    let n = data.len().min(512);
    hdr[..n].copy_from_slice(&data[..n]);
    if let Some(sz) = crate::lazyfs::index_member_size(&hdr) {
        assert!(sz <= 256 << 20);
    }
    let mut blob = alloc::vec::Vec::from(data);
    if blob.len() >= 24 + 32 {
        let body = blob.len() - 32;
        blob[16..24].copy_from_slice(&(body as u64).to_le_bytes());
        let h: [u8; 32] = Sha256::digest(&blob[..body]).into();
        blob[body..].copy_from_slice(&h);
    }
    if let Ok(entries) = crate::lazyfs::parse_index(&blob, 2048) {
        let mut vfs = CowVfs::new(1 << 20);
        let _ = crate::lazyfs::mount_index(&mut vfs, entries);
    }
}

/// Syscall dispatch: each 56-byte chunk is one `(nr, a1..a6)` call on a
/// single process. `exit`/`exit_group` are skipped so the sequence runs on.
pub fn dispatch(data: &[u8]) {
    use hal::syscall::SyscallArgs;
    let mut proc = crate::linux_abi::ProcessContext::new(7, CowVfs::new(1 << 16));
    let w = |c: &[u8], i: usize| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap());
    for c in data.chunks_exact(56).take(64) {
        let nr = w(c, 0) % 512;
        if nr == 60 || nr == 231 {
            continue;
        }
        let action = proc.dispatch(SyscallArgs {
            nr,
            a1: w(c, 1),
            a2: w(c, 2),
            a3: w(c, 3),
            a4: w(c, 4),
            a5: w(c, 5),
            a6: w(c, 6),
        });
        // Every rejected input must surface as a real Linux errno: a value in
        // the kernel's error window [-4095, -1] must be -1..=-133 (EPERM..
        // EHWPOISON); internal codes (ERESTART*, 512+) must never leak.
        if let hal::syscall::SyscallAction::Return(r) = action {
            assert!(
                !(-4095..=-134).contains(&r),
                "syscall {nr} returned non-Linux errno {r}"
            );
        }
    }
}
