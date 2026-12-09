//! Safe POSIX USTAR `tar` rootfs loader into `CowVfs` (`#![forbid(unsafe_code)]`).
//!
//! Enables mounting full Linux rootfs images (`/bin`, `/lib`, `/usr`, Rust toolchains)
//! from NVMe sectors or initramfs archives directly into the O(1) CoW VFS.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::vfs::CowVfs;

/// Parse an octal ASCII field from a 512-byte USTAR header.
pub(crate) fn parse_octal(field: &[u8]) -> Result<usize, &'static str> {
    let mut val = 0usize;
    let mut digits = false;
    let mut ended = false;
    for &b in field {
        match b {
            b'0'..=b'7' if !ended => {
                digits = true;
                val = val
                    .checked_mul(8)
                    .and_then(|v| v.checked_add((b - b'0') as usize))
                    .ok_or("tar octal overflow")?;
            }
            b' ' if !digits && !ended => (),
            0 | b' ' => ended = true,
            _ => return Err("invalid tar octal field"),
        }
    }
    if digits {
        Ok(val)
    } else {
        Err("empty tar octal field")
    }
}

/// Decode POSIX USTAR's prefix[155]/name[100] as one relative UTF-8 path.
/// Return a canonical absolute VFS key (empty for the archive root).
fn archive_path(hdr: &[u8]) -> Result<String, &'static str> {
    if !has_ustar_magic(hdr) {
        return Err("invalid POSIX USTAR header");
    }
    join_path(ustar_field(&hdr[345..500])?, ustar_field(&hdr[..100])?)
}

/// A NUL-terminated (or full-width) USTAR text field as UTF-8.
fn ustar_field(bytes: &[u8]) -> Result<&str, &'static str> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..end]).map_err(|_| "invalid tar path encoding")
}

/// One path component of a tar member: `Ok(true)` keeps it, `Ok(false)`
/// skips it (`""`/`"."`), `..` is rejected. Every kept component is
/// non-empty and slash-free, so the joined key stays inside the mount root.
fn component(part: &str) -> Result<bool, &'static str> {
    match part {
        "" | "." => Ok(false),
        ".." => Err("parent component in tar path"),
        _ => Ok(true),
    }
}

pub(crate) fn has_ustar_magic(hdr: &[u8]) -> bool {
    hdr.get(257..265) == Some(b"ustar\x0000".as_slice())
}

fn member_size(header: &[u8; 512]) -> Result<usize, &'static str> {
    let size = parse_octal(&header[124..136])?;
    if header[156] == b'5' && size != 0 {
        return Err("tar directory has a payload");
    }
    Ok(size)
}

/// Join USTAR `prefix` and `name` into a canonical absolute VFS key,
/// rejecting absolute and `..` components.
fn join_path(prefix: &str, name: &str) -> Result<String, &'static str> {
    if name.is_empty() || prefix.starts_with('/') || name.starts_with('/') {
        return Err("invalid relative tar path");
    }
    let mut full = String::new();
    for part in prefix.split('/').chain(name.split('/')) {
        if component(part)? {
            full.push('/');
            full.push_str(part);
        }
    }
    Ok(full)
}

pub(crate) fn ensure_dir(vfs: &mut CowVfs, path: &str) -> Result<(), &'static str> {
    match vfs.mkdir("/", path) {
        Ok(()) => Ok(()),
        Err(crate::vfs::VfsError::AlreadyExists) if vfs.is_dir("/", path) => Ok(()),
        Err(_) => Err("tar vfs mkdir failed"),
    }
}

/// Mount a POSIX USTAR tar archive into `vfs`, returning the number of files/dirs loaded.
pub fn mount_tar(vfs: &mut CowVfs, tar: &[u8]) -> Result<usize, &'static str> {
    let mut off = 0usize;
    let mut count = 0usize;
    while off < tar.len() {
        let hdr: &[u8; 512] = tar[off..]
            .get(..512)
            .ok_or("truncated tar header")?
            .try_into()
            .map_err(|_| "truncated tar header")?;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let full = archive_path(hdr)?;
        let size = member_size(hdr)?;
        let typeflag = hdr[156];
        off += 512;

        let data_end = off.checked_add(size).ok_or("tar size overflow")?;
        if data_end > tar.len() {
            return Err("truncated tar entry");
        }
        let next = data_end
            .checked_next_multiple_of(512)
            .ok_or("tar size overflow")?;
        if next > tar.len() {
            return Err("truncated tar padding");
        }
        if !full.is_empty() {
            if typeflag == b'5' {
                for (index, _) in full.match_indices('/').skip(1) {
                    ensure_dir(vfs, &full[..index])?;
                }
                ensure_dir(vfs, &full)?;
                count += 1;
            } else if typeflag == 0 || typeflag == b'0' {
                for (index, _) in full.match_indices('/').skip(1) {
                    ensure_dir(vfs, &full[..index])?;
                }
                let mode = parse_octal(&hdr[100..108])? as u16 & 0o7777;
                vfs.write_file_mode("/", &full, &tar[off..data_end], mode)
                    .map_err(|_| "tar vfs write failed")?;
                count += 1;
            }
        }
        off = next;
    }
    Ok(count)
}

/// Write `data` (rounded up to 512-byte sectors) to NVMe starting at `start_lba`.
pub fn write_tar_to_nvme(
    mut write_sector: impl FnMut(u64, &[u8; 512]) -> Result<(), &'static str>,
    start_lba: u64,
    tar: &[u8],
) -> Result<usize, &'static str> {
    let count = tar.len().div_ceil(512);
    if count != 0 {
        start_lba
            .checked_add((count - 1) as u64)
            .ok_or("tar LBA overflow")?;
    }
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

/// Import at most `num_sectors` 512-byte blocks, stopping at the first zero
/// header. Scratch memory is bounded by the largest entry, not the maximum
/// archive extent. File payloads are still eagerly imported into `CowVfs`.
pub fn mount_tar_from_nvme(
    mut read_sector: impl FnMut(u64, &mut [u8; 512]) -> Result<(), &'static str>,
    start_lba: u64,
    num_sectors: usize,
    vfs: &mut CowVfs,
) -> Result<usize, &'static str> {
    let end = start_lba
        .checked_add(num_sectors as u64)
        .ok_or("tar LBA overflow")?;
    let mut lba = start_lba;
    let mut mounted = 0;
    let mut header = [0u8; 512];
    while lba < end {
        read_sector(lba, &mut header)?;
        if header.iter().all(|&b| b == 0) {
            return Ok(mounted);
        }
        // Validate the complete member name and USTAR version before doing
        // any I/O or reserving scratch space for its advertised payload.
        let path = archive_path(&header)?;
        let size = member_size(&header)?;
        let sectors = size.checked_add(511).ok_or("tar size overflow")? / 512;
        let next = lba
            .checked_add(1)
            .and_then(|n| n.checked_add(sectors as u64))
            .filter(|&n| n <= end)
            .ok_or("truncated tar entry")?;
        // The eager importer ignores unsupported member types and the root
        // entry. Their body is not needed even to find the following header.
        if path.is_empty() || !matches!(header[156], 0 | b'0' | b'5') {
            lba = next;
            continue;
        }
        if matches!(header[156], 0 | b'0') {
            // The actual write checks again. This check avoids buffering a
            // member already known to exceed the destination's quota.
            vfs.check_write_quota("/", &path, size)
                .map_err(|_| "tar vfs write failed")?;
        }
        let capacity = sectors
            .checked_add(1)
            .and_then(|n| n.checked_mul(512))
            .ok_or("tar size overflow")?;
        let mut entry = Vec::new();
        entry
            .try_reserve_exact(capacity)
            .map_err(|_| "OOM reading tar entry")?;
        entry.extend_from_slice(&header);
        for sector in (lba + 1)..next {
            let mut data = [0u8; 512];
            read_sector(sector, &mut data)?;
            entry.extend_from_slice(&data);
        }
        mounted += mount_tar(vfs, &entry)?;
        lba = next;
    }
    Ok(mounted)
}

/// Build a minimal POSIX USTAR tar archive in memory (used for self-tests & initramfs packing).
pub fn build_ustar(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, data) in entries {
        let mut hdr = [0u8; 512];
        let (prefix, leaf) = if name.len() <= 100 {
            ("", name)
        } else {
            let (split, _) = name
                .rmatch_indices('/')
                .find(|&(i, _)| i > 0 && i <= 155 && (1..=100).contains(&(name.len() - i - 1)))
                .expect("fixture path cannot be represented in POSIX USTAR");
            (&name[..split], &name[split + 1..])
        };
        hdr[..leaf.len()].copy_from_slice(leaf.as_bytes());
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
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

/// On-demand NVMe block-indexed USTAR entry (0 bytes of file payload loaded at boot).
#[derive(Clone, Debug)]
pub struct LazyTarEntry {
    pub data_lba: u64,
    pub size: usize,
}

/// Lazy NVMe-backed USTAR index for multi-GiB rootfs / `crates.io` caches (`#![forbid(unsafe_code)]`).
/// Scans only 512-byte USTAR headers at boot (skipping file payloads) and reads individual
/// files from NVMe LBAs on demand.
pub struct LazyTarIndex {
    entries: alloc::collections::BTreeMap<alloc::string::String, LazyTarEntry>,
}

impl LazyTarIndex {
    /// Scan USTAR headers starting at `start_lba` without reading file payloads into RAM.
    pub fn scan_nvme<F>(
        mut read_sector: F,
        start_lba: u64,
        max_sectors: u64,
    ) -> Result<Self, &'static str>
    where
        F: FnMut(u64, &mut [u8; 512]) -> Result<(), &'static str>,
    {
        let mut entries = alloc::collections::BTreeMap::new();
        let mut lba = start_lba;
        let end_lba = start_lba
            .checked_add(max_sectors)
            .ok_or("tar LBA overflow")?;
        let mut hdr = [0u8; 512];
        while lba < end_lba {
            read_sector(lba, &mut hdr)?;
            if hdr.iter().all(|&b| b == 0) {
                break;
            }
            let full = archive_path(&hdr)?;
            let size = member_size(&hdr)?;
            let typeflag = hdr[156];
            let data_lba = lba + 1;
            let data_sectors = ((size as u64) + 511) / 512;
            let next = data_lba
                .checked_add(data_sectors)
                .filter(|&next| next <= end_lba)
                .ok_or("truncated tar entry")?;
            if (typeflag == b'0' || typeflag == 0) && !full.is_empty() {
                entries.insert(full, LazyTarEntry { data_lba, size });
            }
            lba = next;
        }
        Ok(Self { entries })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Read a single file's bytes on demand from NVMe LBAs.
    pub fn read_file<F>(&self, mut read_sector: F, path: &str) -> Result<Vec<u8>, &'static str>
    where
        F: FnMut(u64, &mut [u8; 512]) -> Result<(), &'static str>,
    {
        let entry = self.entries.get(path).ok_or("not found in LazyTarIndex")?;
        let mut out = Vec::new();
        out.try_reserve_exact(entry.size)
            .map_err(|_| "OOM reading tar entry")?;
        let mut sec = [0u8; 512];
        let mut rem = entry.size;
        let mut lba = entry.data_lba;
        while rem > 0 {
            read_sector(lba, &mut sec)?;
            let take = rem.min(512);
            out.extend_from_slice(&sec[..take]);
            rem -= take;
            lba += 1;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sectors(tar: &[u8]) -> impl FnMut(u64, &mut [u8; 512]) -> Result<(), &'static str> + '_ {
        |lba, out| {
            let start = lba as usize * 512;
            out.copy_from_slice(tar.get(start..start + 512).ok_or("read past archive")?);
            Ok(())
        }
    }

    #[test]
    fn distinct_full_width_prefixes_preserve_same_leaf_in_both_readers() {
        let leaf = "z".repeat(100);
        let first = alloc::format!("{}/{}", "a".repeat(155), leaf);
        let second = alloc::format!("{}/{}", "b".repeat(155), leaf);
        let entries: [(&str, &[u8]); 2] = [(&first, b"one"), (&second, b"two")];
        let tar = build_ustar(&entries);
        assert_eq!(&tar[..100], leaf.as_bytes());
        assert_eq!(&tar[345..500], &[b'a'; 155]);
        let mut vfs = CowVfs::new(4096);
        assert_eq!(mount_tar(&mut vfs, &tar), Ok(2));
        let index = LazyTarIndex::scan_nvme(sectors(&tar), 0, (tar.len() / 512) as u64).unwrap();
        assert_eq!(index.len(), 2);
        for (name, data) in entries {
            let path = alloc::format!("/{name}");
            assert_eq!(&*vfs.read_file("/", &path).unwrap(), data);
            assert_eq!(index.read_file(sectors(&tar), &path).unwrap(), data);
        }
    }

    #[test]
    fn neither_reader_accepts_traversal_in_either_field() {
        for (prefix, name) in [
            ("pkg/..", "file"),
            ("pkg", "x/../file"),
            ("/pkg", "file"),
            ("pkg", "/file"),
        ] {
            let mut tar = build_ustar(&[(name, b"payload")]);
            tar[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
            let mut vfs = CowVfs::new(4096);
            assert!(mount_tar(&mut vfs, &tar).is_err());
            assert!(LazyTarIndex::scan_nvme(sectors(&tar), 0, 4).is_err());
        }
    }

    #[test]
    fn nvme_import_stops_at_end_marker_without_reading_maximum_extent() {
        let tar = build_ustar(&[("bin/a", b"hello"), ("bin/b", &[42; 513])]);
        let mut reads = 0;
        let mut vfs = CowVfs::new(4096);
        let count = mount_tar_from_nvme(
            |lba, out| {
                let start = (lba - 100) as usize * 512;
                let bytes = tar.get(start..start + 512).ok_or("read past archive")?;
                out.copy_from_slice(bytes);
                reads += 1;
                Ok(())
            },
            100,
            2_000_000,
            &mut vfs,
        )
        .unwrap();
        assert_eq!(count, 2);
        assert_eq!(reads, 6); // two headers, three payload sectors, first EOF header
        assert_eq!(&*vfs.read_file("/", "/bin/b").unwrap(), &[42; 513]);
    }

    #[test]
    fn octal_fields_require_contiguous_digits_and_only_padding_afterward() {
        assert_eq!(parse_octal(b"  0755\0 "), Ok(0o755));
        assert_eq!(parse_octal(b"00000000000\0"), Ok(0));
        for bad in [
            &b""[..],
            b"   \0",
            b"12x3",
            b"1\0x",
            b"1 2",
            b"08",
            b"\x80\x01",
        ] {
            assert!(parse_octal(bad).is_err());
        }
        assert!(parse_octal(&[b'7'; 64]).is_err());
    }

    #[test]
    fn archive_write_checks_last_sector_before_writing_first() {
        let bytes = [42; 513];
        assert_eq!(
            write_tar_to_nvme(|_, _| unreachable!(), u64::MAX, &bytes),
            Err("tar LBA overflow")
        );
        assert_eq!(
            write_tar_to_nvme(|_, _| unreachable!(), u64::MAX, &[]),
            Ok(0)
        );
        let mut addresses = Vec::new();
        assert_eq!(
            write_tar_to_nvme(
                |lba, sector| {
                    addresses.push(lba);
                    if lba == u64::MAX {
                        assert_eq!(sector[0], 42);
                        assert_eq!(&sector[1..], &[0; 511]);
                    } else {
                        assert_eq!(sector, &[42; 512]);
                    }
                    Ok(())
                },
                u64::MAX - 1,
                &bytes
            ),
            Ok(2)
        );
        assert_eq!(addresses, [u64::MAX - 1, u64::MAX]);
    }

    #[test]
    fn lazy_index_checks_media_extent_before_exposing_entry() {
        let tar = build_ustar(&[("data", &[7; 513])]);
        assert!(matches!(
            LazyTarIndex::scan_nvme(|_, _| unreachable!(), u64::MAX, 1),
            Err("tar LBA overflow")
        ));
        let read_header = |lba, out: &mut [u8; 512]| {
            assert_eq!(lba, u64::MAX - 3);
            out.copy_from_slice(&tar[..512]);
            Ok(())
        };
        assert!(matches!(
            LazyTarIndex::scan_nvme(read_header, u64::MAX - 3, 2),
            Err("truncated tar entry")
        ));
        let index = LazyTarIndex::scan_nvme(read_header, u64::MAX - 3, 3).unwrap();
        let bytes = index
            .read_file(
                |lba, out| {
                    assert!((u64::MAX - 2..u64::MAX).contains(&lba));
                    sectors(&tar)(lba - (u64::MAX - 3), out)
                },
                "/data",
            )
            .unwrap();
        assert_eq!(bytes, &[7; 513]);
    }

    #[test]
    fn partial_header_or_padding_is_not_a_complete_member() {
        let tar = build_ustar(&[("tmp/file", b"x")]);
        for (len, why) in [
            (511, "truncated tar header"),
            (512, "truncated tar entry"),
            (513, "truncated tar padding"),
            (1023, "truncated tar padding"),
        ] {
            let mut vfs = CowVfs::new(8);
            assert_eq!(mount_tar(&mut vfs, &tar[..len]), Err(why));
            assert!(vfs.read_file("/tmp", "file").is_err());
        }
        let mut vfs = CowVfs::new(8);
        assert_eq!(mount_tar(&mut vfs, &tar[..1024]), Ok(1));
        assert_eq!(&*vfs.read_file("/tmp", "file").unwrap(), b"x");
    }

    #[test]
    fn directory_receipt_requires_a_real_directory() {
        let mut dir = build_ustar(&[("tmp/sub", b"")]);
        dir[156] = b'5';
        let mut vfs = CowVfs::new(16);
        vfs.set_max_inodes(0);
        assert_eq!(mount_tar(&mut vfs, &dir), Err("tar vfs mkdir failed"));
        assert!(!vfs.is_dir("/tmp", "sub"));
        vfs.set_max_inodes(2);
        vfs.write_file("/tmp", "sub", b"old").unwrap();
        assert_eq!(mount_tar(&mut vfs, &dir), Err("tar vfs mkdir failed"));
        assert_eq!(&*vfs.read_file("/tmp", "sub").unwrap(), b"old");
        vfs.unlink("/tmp", "sub").unwrap();
        assert_eq!(mount_tar(&mut vfs, &dir), Ok(1));
        assert_eq!(mount_tar(&mut vfs, &dir), Ok(1));
        assert!(vfs.is_dir("/tmp", "sub"));
    }

    #[test]
    fn nonempty_directory_is_rejected_by_all_readers_at_its_header() {
        let mut tar = build_ustar(&[("tmp/not-created", &[9; 513])]);
        tar[156] = b'5';
        let header_only = |lba, out: &mut [u8; 512]| {
            assert_eq!(lba, 0);
            out.copy_from_slice(&tar[..512]);
            Ok(())
        };
        let mut vfs = CowVfs::new(4);
        assert_eq!(
            mount_tar(&mut vfs, &tar),
            Err("tar directory has a payload")
        );
        assert_eq!(
            mount_tar_from_nvme(header_only, 0, 4, &mut vfs),
            Err("tar directory has a payload")
        );
        assert!(matches!(
            LazyTarIndex::scan_nvme(header_only, 0, 4),
            Err("tar directory has a payload")
        ));
        assert!(!vfs.is_dir("/tmp", "not-created"));
    }

    #[test]
    fn nvme_import_checks_replacement_quota_before_buffering_payload() {
        let mut vfs = CowVfs::new(4);
        vfs.write_file("/tmp", "dst", b"kept").unwrap();
        for (data, expected) in [
            (&b"large"[..], Err("tar vfs write failed")),
            (&b"next"[..], Ok(1)),
        ] {
            let tar = build_ustar(&[("tmp/dst", data)]);
            let mut reads = Vec::new();
            let result = mount_tar_from_nvme(
                |lba, out| {
                    reads.push(lba);
                    sectors(&tar)(lba, out)
                },
                0,
                tar.len() / 512,
                &mut vfs,
            );
            assert_eq!(result, expected);
            if result.is_err() {
                assert_eq!(reads, [0]);
                assert_eq!(&*vfs.read_file("/tmp", "dst").unwrap(), b"kept");
            } else {
                assert_eq!(reads, [0, 1, 2]);
                assert_eq!(&*vfs.read_file("/tmp", "dst").unwrap(), b"next");
            }
            assert_eq!(vfs.usage().bytes, 4);
        }
    }

    #[test]
    fn nvme_skips_ignored_payload_but_imports_the_next_member() {
        let mut tar = build_ustar(&[("ignored", &[1; 513]), ("kept", b"ok")]);
        tar[156] = b'7';
        let mut reads = Vec::new();
        let mut vfs = CowVfs::new(16);
        let count = mount_tar_from_nvme(
            |lba, out| {
                reads.push(lba);
                sectors(&tar)(lba, out)
            },
            0,
            (tar.len() / 512) as usize,
            &mut vfs,
        )
        .unwrap();
        assert_eq!(reads, [0, 3, 4, 5]);
        assert_eq!(count, 1);
        assert!(vfs.read_file("/", "/ignored").is_err());
        assert_eq!(&*vfs.read_file("/", "/kept").unwrap(), b"ok");
    }

    #[test]
    fn nvme_import_refuses_invalid_header_before_any_payload_io() {
        for (offset, byte) in [(263, b'9'), (0, b'/'), (345, 0xff)] {
            let mut tar = build_ustar(&[("bin/a", &[42; 513])]);
            tar[offset] = byte;
            let mut vfs = CowVfs::new(4096);
            let result = mount_tar_from_nvme(
                |lba, out| {
                    assert_eq!(lba, 100, "read payload before validating member header");
                    out.copy_from_slice(&tar[..512]);
                    Ok(())
                },
                100,
                4,
                &mut vfs,
            );
            assert!(result.is_err());
            assert_eq!(vfs.usage().bytes, 0);
        }
    }

    #[test]
    fn nvme_import_rejects_truncated_extent_before_reading_payload() {
        let tar = build_ustar(&[("bin/a", &[42; 513])]);
        let mut reads = 0;
        let result = mount_tar_from_nvme(
            |_, out| {
                out.copy_from_slice(&tar[..512]);
                reads += 1;
                Ok(())
            },
            100,
            2,
            &mut CowVfs::new(4096),
        );
        assert_eq!(result, Err("truncated tar entry"));
        assert_eq!(reads, 1);
        assert_eq!(
            mount_tar_from_nvme(|_, _| unreachable!(), u64::MAX, 2, &mut CowVfs::new(4096)),
            Err("tar LBA overflow")
        );
    }

    #[test]
    fn ustar_roundtrip_mounts_files_into_cow_vfs() {
        let tar = build_ustar(&[("bin/hello", b"elf-bytes"), ("etc/motd", b"rust-kernel")]);
        let mut vfs = CowVfs::new(64 * 1024);
        assert_eq!(mount_tar(&mut vfs, &tar).unwrap(), 2);
        assert_eq!(&*vfs.read_file("/", "/bin/hello").unwrap(), b"elf-bytes");
        assert_eq!(&*vfs.read_file("/", "/etc/motd").unwrap(), b"rust-kernel");
    }
}

/// P3.1: USTAR header field decoders never panic on arbitrary header bytes.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(13)]
    fn prove_tar_parse_octal_panic_free_and_bounded() {
        let f: [u8; 12] = kani::any();
        if let Ok(value) = parse_octal(&f) {
            assert!(value < 1usize << 36);
        }
    }

    /// `archive_path` = `has_ustar_magic` + `ustar_field` x2 + `join_path`,
    /// and `join_path` is a fold of `component` steps; each step is proved
    /// (`has_ustar_magic` is panic-free by construction: it uses `get`)
    /// (the whole `String`-building fold exceeds CBMC's memory budget).
    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_tar_ustar_field_panic_free() {
        let f: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= f.len());
        if let Ok(s) = ustar_field(&f[..len]) {
            assert!(s.len() <= len && !s.as_bytes().contains(&0));
        }
    }

    /// Containment step: a kept component is never `..`, never empty and
    /// contains no `/`, so `/`-joining kept components cannot escape the root.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_tar_component_contained() {
        let b: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= b.len() && !b[..len].contains(&b'/'));
        if let Ok(p) = core::str::from_utf8(&b[..len]) {
            match component(p) {
                Ok(true) => assert!(!p.is_empty() && p != "." && p != ".."),
                Ok(false) => assert!(p.is_empty() || p == "."),
                Err(_) => assert!(p == ".."),
            }
        }
    }
}
