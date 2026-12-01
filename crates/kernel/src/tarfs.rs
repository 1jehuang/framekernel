//! Safe POSIX USTAR `tar` rootfs loader into `CowVfs` (`#![forbid(unsafe_code)]`).
//!
//! Enables mounting full Linux rootfs images (`/bin`, `/lib`, `/usr`, Rust toolchains)
//! from NVMe sectors or initramfs archives directly into the O(1) CoW VFS.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::vfs::CowVfs;

/// Parse an octal ASCII field from a 512-byte USTAR header.
fn parse_octal(field: &[u8]) -> usize {
    let mut val = 0usize;
    for &b in field {
        if b == 0 || b == b' ' {
            break;
        }
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | ((b - b'0') as usize);
        }
    }
    val
}

/// Mount a POSIX USTAR tar archive into `vfs`, returning the number of files/dirs loaded.
pub fn mount_tar(vfs: &mut CowVfs, tar: &[u8]) -> Result<usize, &'static str> {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + 512 <= tar.len() {
        let hdr = &tar[off..off + 512];
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_end = hdr[0..100].iter().position(|&b| b == 0).unwrap_or(100);
        let raw_name = core::str::from_utf8(&hdr[0..name_end]).map_err(|_| "invalid tar name")?;
        let size = parse_octal(&hdr[124..136]);
        let typeflag = hdr[156];
        off += 512;

        let data_end = off.checked_add(size).ok_or("tar size overflow")?;
        if data_end > tar.len() {
            return Err("truncated tar entry");
        }
        let clean = raw_name.trim_start_matches("./").trim_start_matches('/');
        if !clean.is_empty() {
            let full = alloc::format!("/{clean}");
            if typeflag == b'5' || raw_name.ends_with('/') {
                let _ = vfs.mkdir("/", full.trim_end_matches('/'));
                count += 1;
            } else if typeflag == 0 || typeflag == b'0' {
                // Ensure parent directories exist.
                let mut cur = String::new();
                let parts: Vec<&str> = clean.split('/').collect();
                for dir in &parts[..parts.len().saturating_sub(1)] {
                    cur.push('/');
                    cur.push_str(dir);
                    let _ = vfs.mkdir("/", &cur);
                }
                vfs.write_file("/", &full, &tar[off..data_end])
                    .map_err(|_| "tar vfs write failed")?;
                count += 1;
            }
        }
        off = (data_end + 511) & !511;
    }
    Ok(count)
}

/// Write `data` (rounded up to 512-byte sectors) to NVMe starting at `start_lba`.
pub fn write_tar_to_nvme(
    mut write_sector: impl FnMut(u64, &[u8; 512]) -> Result<(), &'static str>,
    start_lba: u64,
    tar: &[u8],
) -> Result<usize, &'static str> {
    let mut sectors = 0usize;
    let mut off = 0usize;
    while off < tar.len() {
        let mut sec = [0u8; 512];
        let len = (tar.len() - off).min(512);
        sec[..len].copy_from_slice(&tar[off..off + len]);
        write_sector(start_lba + sectors as u64, &sec)?;
        sectors += 1;
        off += 512;
    }
    Ok(sectors)
}

/// Stream `num_sectors` 512-byte blocks from NVMe starting at `start_lba` and mount
/// the resulting USTAR tar archive into `vfs`.
pub fn mount_tar_from_nvme(
    mut read_sector: impl FnMut(u64, &mut [u8; 512]) -> Result<(), &'static str>,
    start_lba: u64,
    num_sectors: usize,
    vfs: &mut CowVfs,
) -> Result<usize, &'static str> {
    let mut buf = Vec::with_capacity(num_sectors * 512);
    let mut sec = [0u8; 512];
    for i in 0..num_sectors {
        read_sector(start_lba + i as u64, &mut sec)?;
        buf.extend_from_slice(&sec);
    }
    mount_tar(vfs, &buf)
}

/// Build a minimal POSIX USTAR tar archive in memory (used for self-tests & initramfs packing).
pub fn build_ustar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        hdr[0..nlen].copy_from_slice(&nb[..nlen]);
        hdr[100..107].copy_from_slice(b"0000755");
        let sz_str = alloc::format!("{:011o}", data.len());
        hdr[124..135].copy_from_slice(sz_str.as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        // Compute USTAR header checksum with checksum field (148..156) filled with spaces.
        hdr[148..156].fill(b' ');
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let cksum = alloc::format!("{:06o}\0 ", sum);
        hdr[148..156].copy_from_slice(cksum.as_bytes());

        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let pad = (512 - (data.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ustar_roundtrip_mounts_files_into_cow_vfs() {
        let tar = build_ustar(&[("bin/hello", b"elf-bytes"), ("etc/motd", b"rust-kernel")]);
        let mut vfs = CowVfs::new(64 * 1024);
        assert_eq!(mount_tar(&mut vfs, &tar).unwrap(), 2);
        assert_eq!(&*vfs.read_file("/", "/bin/hello").unwrap(), b"elf-bytes");
        assert_eq!(&*vfs.read_file("/", "/etc/motd").unwrap(), b"rust-kernel");
    }
}
