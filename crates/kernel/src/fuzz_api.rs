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
