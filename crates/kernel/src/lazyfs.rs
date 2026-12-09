//! M-lazy-1: lazy NVMe rootfs (docs/design/lazy-cas-pagein.md).
//!
//! Image build (`scripts/rk-tar-index.py`) prepends a `.rk-index` member to
//! the rootfs USTAR tar. Its payload lists every directory and regular file
//! as `(kind, mode, size, data sector, sha256, path)` plus a trailing sha256
//! over the whole index. At boot the kernel reads only that member, mounts
//! the files as [`LazyFile`] inodes (0 payload bytes resident), and a file's
//! first `read_file` pulls its sectors from NVMe into frames, checks the
//! sha256 and caches the result by content hash, so every tenant, fork and
//! snapshot that names the same content shares one copy. A short read or
//! hash mismatch is `EIO`, never a panic.
//!
//! Granularity is a whole file (page-granular faults are M-lazy-2).

use crate::filedata::FileData;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};
use hal::mm::SpinLock;
use sha2::{Digest, Sha256};

/// Tar member name of the index (first member of an indexed rootfs tar).
pub const INDEX_NAME: &[u8] = b".rk-index";
const MAGIC: &[u8; 8] = b"RKIDX1\0\0";
const HDR: usize = 24;
const ENT_FIXED: usize = 56;
// Fixed fields, at least one path byte, then padding to an 8-byte boundary.
const MIN_ENTRY: usize = (ENT_FIXED + 1).next_multiple_of(8);

/// Boot-configured tar scan window, not a partition or verified archive length.
#[derive(Clone, Copy)]
pub(crate) struct TarWindow {
    pub start: u64,
    pub sectors: u64,
}

impl TarWindow {
    pub(crate) fn contains(self, lba: u64, sectors: u64) -> bool {
        self.start.checked_add(self.sectors).is_some()
            && lba
                .checked_sub(self.start)
                .and_then(|off| off.checked_add(sectors))
                .is_some_and(|end| end <= self.sectors)
    }

    pub(crate) fn parse(self, blob: &[u8]) -> Result<Vec<IndexEntry>, &'static str> {
        let entries = parse_index(blob, self.start)?;
        let metadata = 1 + (blob.len() as u64).div_ceil(512);
        if metadata > self.sectors
            || entries.iter().any(|entry| match entry {
                IndexEntry::File { file, .. } => {
                    file.lba - self.start < metadata
                        || !self.contains(file.lba, file.size.div_ceil(4096) * 8)
                }
                _ => false,
            })
        {
            return Err("rk-index: outside rootfs payload window");
        }
        Ok(entries)
    }
}

/// One lower-layer file: where its bytes live and what they must hash to.
#[derive(Debug, PartialEq, Eq)]
pub struct LazyFile {
    /// Absolute NVMe LBA (512 B sectors) of the first data byte.
    pub lba: u64,
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum IndexEntry {
    Dir {
        path: String,
        mode: u16,
    },
    File {
        path: String,
        mode: u16,
        file: LazyFile,
    },
}

fn le(b: &[u8], off: usize, n: usize) -> u64 {
    b[off..off + n]
        .iter()
        .rev()
        .fold(0u64, |a, &x| (a << 8) | u64::from(x))
}

/// Parse and authenticate an index blob. `tar_lba` is the LBA of the tar's
/// first sector (data sectors in the blob are relative to it). Every bound
/// is checked; any malformed input is an `Err`.
pub fn parse_index(blob: &[u8], tar_lba: u64) -> Result<Vec<IndexEntry>, &'static str> {
    if blob.len() < HDR + 32 || &blob[..8] != MAGIC {
        return Err("rk-index: bad magic");
    }
    let count = le(blob, 8, 4) as usize;
    if le(blob, 12, 4) != 0 {
        return Err("rk-index: unsupported header flags");
    }
    let body = usize::try_from(le(blob, 16, 8)).map_err(|_| "rk-index: size")?;
    if body < HDR || body.checked_add(32) != Some(blob.len()) {
        return Err("rk-index: length mismatch");
    }
    let want: [u8; 32] = Sha256::digest(&blob[..body]).into();
    if want[..] != blob[body..] {
        return Err("rk-index: checksum mismatch");
    }
    parse_entries(&blob[..body], count, tar_lba)
}
/// Fixed part of one `.rk-index` entry at `off`, bounds-checked.
pub(crate) struct EntryHdr {
    pub kind: u8,
    pub mode: u16,
    pub size: u64,
    pub rel: u64,
    pub sha: [u8; 32],
    /// Path bytes, non-empty and inside `blob`.
    pub path: core::ops::Range<usize>,
    /// 8-aligned offset of the next entry; `off < next <= blob.len()`.
    pub next: usize,
}

/// One step of the `parse_entries` walk: decode the entry at `off` without
/// allocating. Panic-free for every `blob`/`off` (Kani-proved).
pub(crate) fn entry_hdr(blob: &[u8], off: usize) -> Result<EntryHdr, &'static str> {
    let fixed = off
        .checked_add(ENT_FIXED)
        .and_then(|e| blob.get(off..e))
        .ok_or("rk-index: truncated entry")?;
    let u16_at = |i: usize| u16::from_le_bytes([fixed[i], fixed[i + 1]]);
    let u64_at = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&fixed[i..i + 8]);
        u64::from_le_bytes(b)
    };
    let plen = usize::from(u16_at(4));
    if fixed[1] != 0 || u16_at(6) != 0 {
        return Err("rk-index: unsupported entry flags");
    }
    let start = off + ENT_FIXED;
    let end = start + plen; // plen < 2^16 and start <= blob.len(): no overflow
    if plen == 0 || end > blob.len() {
        return Err("rk-index: bad path length");
    }
    let next = (end + 7) & !7;
    let padding = blob.get(end..next).ok_or("rk-index: truncated padding")?;
    if padding.iter().any(|&b| b != 0) {
        return Err("rk-index: nonzero padding");
    }
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&fixed[24..56]);
    Ok(EntryHdr {
        kind: fixed[0],
        mode: u16_at(2) & 0o7777,
        size: u64_at(8),
        rel: u64_at(16),
        sha,
        path: start..end,
        next,
    })
}

/// An index path must be absolute, contain no NUL, and have no `..` component.
pub(crate) fn index_path_ok(path: &str) -> bool {
    index_path_bytes_ok(path.as_bytes())
}

fn index_path_bytes_ok(bytes: &[u8]) -> bool {
    if bytes.first() != Some(&b'/') {
        return false;
    }
    let mut start = 1;
    for i in 1..bytes.len() {
        if bytes[i] == 0 {
            return false;
        }
        if bytes[i] == b'/' {
            if &bytes[start..i] == b".." {
                return false;
            }
            start = i + 1;
        }
    }
    &bytes[start..] != b".."
}

/// `fetch` issues 4096-byte reads in 512-byte LBA units. Check the last
/// sector actually read, including padding, not just the first sector.
fn file_start(tar_lba: u64, rel: u64, size: u64) -> Result<u64, &'static str> {
    let start = tar_lba.checked_add(rel).ok_or("rk-index: LBA overflow")?;
    let padded = size
        .div_ceil(4096)
        .checked_mul(4096)
        .ok_or("rk-index: size overflow")?;
    if padded != 0 {
        start
            .checked_add(padded / 512 - 1)
            .ok_or("rk-index: LBA overflow")?;
    }
    Ok(start)
}

/// Decode the authenticated index body (`body = blob[..body_len]`, header
/// included). Split from [`parse_index`] so the entry decoder is model
/// checked without SHA-256 (`kani_proofs`). `count` is untrusted: it is
/// bounded by what the body can hold before anything is reserved, so a
/// forged count cannot make the kernel reserve gigabytes (P3.1).
pub(crate) fn parse_entries(
    blob: &[u8],
    count: usize,
    tar_lba: u64,
) -> Result<Vec<IndexEntry>, &'static str> {
    let body = blob.len();
    if body < HDR || count > (body - HDR) / MIN_ENTRY {
        return Err("rk-index: entry count exceeds body");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| "rk-index: OOM")?;
    let mut off = HDR;
    for _ in 0..count {
        // Loop invariant (proved per step by `prove_rk_index_entry_hdr_contained`):
        // HDR <= off <= body and `off` strictly increases, so the walk ends.
        let e = entry_hdr(blob, off)?;
        let path =
            core::str::from_utf8(&blob[e.path.clone()]).map_err(|_| "rk-index: path not UTF-8")?;
        if !index_path_ok(path) {
            return Err("rk-index: invalid path");
        }
        let mut owned = String::new();
        owned
            .try_reserve_exact(path.len())
            .map_err(|_| "rk-index: OOM")?;
        owned.push_str(path);
        let path = owned;
        out.push(match e.kind {
            0 => {
                let lba = file_start(tar_lba, e.rel, e.size)?;
                IndexEntry::File {
                    path,
                    mode: e.mode,
                    file: LazyFile {
                        lba,
                        size: e.size,
                        sha256: e.sha,
                    },
                }
            }
            1 => IndexEntry::Dir { path, mode: e.mode },
            _ => return Err("rk-index: unknown kind"),
        });
        off = e.next;
    }
    if off != body {
        return Err("rk-index: trailing bytes");
    }
    Ok(out)
}

/// Payload size of a leading `.rk-index` USTAR member, from its header.
/// `None` for any other member (unindexed image) or a size over 256 MiB.
pub fn index_member_size(hdr: &[u8; 512]) -> Option<usize> {
    let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
    if &hdr[..name_end] != INDEX_NAME
        || hdr[345] != 0
        || !crate::tarfs::has_ustar_magic(hdr)
        || !matches!(hdr[156], 0 | b'0')
    {
        return None;
    }
    let size = crate::tarfs::parse_octal(&hdr[124..136]).ok()?;
    (size <= 256 << 20).then_some(size)
}

/// Mount parsed entries into `vfs` with zero payload bytes resident.
pub fn mount_index(
    vfs: &mut crate::vfs::CowVfs,
    entries: Vec<IndexEntry>,
) -> Result<usize, &'static str> {
    let mut n = 0;
    for e in entries {
        let path = match &e {
            IndexEntry::Dir { path, .. } | IndexEntry::File { path, .. } => path,
        };
        for (i, _) in path.match_indices('/').skip(1) {
            crate::tarfs::ensure_dir(vfs, &path[..i])?;
        }
        match e {
            // Same as the eager tar mount: directories get the default
            // mode (tar dir modes are not applied by `tarfs::mount_tar`).
            IndexEntry::Dir { path, .. } => {
                crate::tarfs::ensure_dir(vfs, &path)?;
            }
            IndexEntry::File { path, mode, file } => vfs
                .insert_lazy(&path, Arc::new(file), mode)
                .map_err(|_| "rk-index: vfs insert failed")?,
        }
        n += 1;
    }
    Ok(n)
}

/// Reads `buf.len()` (a multiple of 4096, at most [`Backend::max`]) bytes
/// starting at an LBA.
pub type ReadFn = Box<dyn FnMut(u64, &mut [u8]) -> Result<(), &'static str> + Send>;

pub struct Backend {
    pub read: ReadFn,
    /// Largest single read in bytes (multiple of 4096).
    pub max: usize,
}

struct State {
    backend: Option<Backend>,
    cache: BTreeMap<[u8; 32], Arc<FileData>>,
}

static STATE: SpinLock<State> = SpinLock::new(State {
    backend: None,
    cache: BTreeMap::new(),
});

/// Files paged in, NVMe bytes read for them, and hash failures.
pub static PAGE_INS: AtomicU64 = AtomicU64::new(0);
pub static PAGE_IN_BYTES: AtomicU64 = AtomicU64::new(0);
pub static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
pub static VERIFY_FAILS: AtomicU64 = AtomicU64::new(0);

/// Install the device that backs every [`LazyFile`] (once, at mount).
pub fn set_backend(b: Backend) {
    STATE.lock().backend = Some(b);
}

pub fn has_backend() -> bool {
    STATE.lock().backend.is_some()
}

/// Bytes currently resident in the shared content cache.
pub fn resident_bytes() -> u64 {
    STATE.lock().cache.values().map(|f| f.len() as u64).sum()
}

/// Materialize `f`: a shared cached copy, or read + verify from the device.
/// `Err` (the caller's `EIO`) on no backend, device error, OOM or a hash
/// mismatch; nothing unverified is ever returned or cached.
pub fn load(f: &LazyFile) -> Result<Arc<FileData>, ()> {
    let mut st = STATE.lock();
    if let Some(d) = st.cache.get(&f.sha256) {
        if d.len() as u64 != f.size {
            VERIFY_FAILS.fetch_add(1, Relaxed);
            return Err(());
        }
        CACHE_HITS.fetch_add(1, Relaxed);
        return Ok(Arc::clone(d));
    }
    let size = usize::try_from(f.size).map_err(|_| ())?;
    let st = &mut *st;
    let backend = st.backend.as_mut().ok_or(())?;
    let data = fetch(backend, f.lba, size)?;
    let mut h = Sha256::new();
    let mut pos = 0;
    let mut chunk = [0u8; 4096];
    while pos < size {
        let n = data.read_at(pos, &mut chunk);
        h.update(&chunk[..n]);
        pos += n;
    }
    let got: [u8; 32] = h.finalize().into();
    if got != f.sha256 {
        VERIFY_FAILS.fetch_add(1, Relaxed);
        return Err(());
    }
    PAGE_INS.fetch_add(1, Relaxed);
    PAGE_IN_BYTES.fetch_add(f.size, Relaxed);
    let data = Arc::new(data);
    st.cache.insert(f.sha256, Arc::clone(&data));
    Ok(data)
}

/// Read `size` bytes at `lba` through `b` into frame-backed file data.
fn fetch(b: &mut Backend, lba: u64, size: usize) -> Result<FileData, ()> {
    let mut out = FileData::new();
    if size == 0 {
        return Ok(out);
    }
    file_start(lba, 0, size as u64).map_err(|_| ())?;
    let win = b.max / 4096 * 4096;
    if win == 0 {
        return Err(());
    }
    let buf_len = win.min(size.div_ceil(4096).checked_mul(4096).ok_or(())?);
    let mut buf = Vec::new();
    buf.try_reserve_exact(buf_len).map_err(|_| ())?;
    buf.resize(buf_len, 0);
    let mut done = 0usize;
    while done < size {
        let want = (size - done).div_ceil(4096) * 4096;
        let n = want.min(buf.len());
        (b.read)(lba + (done / 512) as u64, &mut buf[..n]).map_err(|_| ())?;
        let take = n.min(size - done);
        out.write_at(done, &buf[..take]).ok_or(())?;
        done += take;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn fetch_refuses_impossible_reads_before_io() {
        let mut b = Backend {
            read: Box::new(|_, _| panic!("unexpected device read")),
            max: 4095,
        };
        assert!(fetch(&mut b, 0, 1).is_err());
        assert_eq!(fetch(&mut b, u64::MAX, 0).unwrap().len(), 0);
        b.max = 4096;
        assert!(fetch(&mut b, u64::MAX - 6, 1).is_err());
        assert!(fetch(&mut b, 0, usize::MAX).is_err());
    }

    /// Mirror of scripts/rk-tar-index.py's encoder.
    fn encode(ents: &[(u8, u16, &str, u64, u64, [u8; 32])]) -> Vec<u8> {
        let mut b = vec![0u8; HDR];
        b[..8].copy_from_slice(MAGIC);
        b[8..12].copy_from_slice(&(ents.len() as u32).to_le_bytes());
        for &(kind, mode, path, size, rel, sha) in ents {
            let mut e = vec![0u8; ENT_FIXED];
            e[0] = kind;
            e[2..4].copy_from_slice(&mode.to_le_bytes());
            e[4..6].copy_from_slice(&(path.len() as u16).to_le_bytes());
            e[8..16].copy_from_slice(&size.to_le_bytes());
            e[16..24].copy_from_slice(&rel.to_le_bytes());
            e[24..56].copy_from_slice(&sha);
            e.extend_from_slice(path.as_bytes());
            while e.len() % 8 != 0 {
                e.push(0);
            }
            b.extend_from_slice(&e);
        }
        let body = b.len() as u64;
        b[16..24].copy_from_slice(&body.to_le_bytes());
        let h: [u8; 32] = Sha256::digest(&b).into();
        b.extend_from_slice(&h);
        b
    }

    /// Regression (P3.1): a forged entry count used to be passed straight
    /// to `try_reserve_exact`, reserving up to 4 Gi entries before the first
    /// one was read. It is now rejected against the body size.
    #[test]
    fn forged_count_rejected_before_reserving() {
        let mut blob = encode(&[(1, 0o755, "/bin", 0, 0, [0; 32])]);
        blob[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let body = blob.len() - 32;
        let h: [u8; 32] = Sha256::digest(&blob[..body]).into();
        blob[body..].copy_from_slice(&h);
        assert_eq!(
            parse_index(&blob, 0),
            Err("rk-index: entry count exceeds body")
        );
        assert!(parse_entries(&blob[..body], 2, 0).is_err());
        for available in ENT_FIXED..MIN_ENTRY {
            assert_eq!(
                parse_entries(&blob[..HDR + available], 1, 0),
                Err("rk-index: entry count exceeds body")
            );
        }
        assert_eq!(parse_entries(&blob[..body], 1, 0).map(|v| v.len()), Ok(1));
    }

    #[test]
    fn checksummed_index_checks_padded_io_extent() {
        let parse = |base, size| parse_index(&encode(&[(0, 0, "/x", size, 1, [0; 32])]), base);
        assert!(parse(u64::MAX - 8, 1).is_ok());
        assert!(parse(u64::MAX - 7, 1).is_err());
        assert!(parse(u64::MAX - 1, 0).is_ok());
        assert!(parse(u64::MAX, 0).is_err());
        assert!(parse(0, u64::MAX - 511).is_err());
    }

    #[test]
    fn boot_window_excludes_metadata_and_bounds_final_read() {
        let window = TarWindow {
            start: 100,
            sectors: 10,
        };
        let parse = |rel, size| window.parse(&encode(&[(0, 0, "/x", size, rel, [0; 32])]));
        assert!(parse(2, 1).is_ok());
        assert!(parse(1, 1).is_err());
        assert!(parse(3, 1).is_err());
        assert!(parse(10, 0).is_ok());
        assert!(parse(11, 0).is_err());
    }

    #[test]
    fn index_member_header() {
        let mut h = [0u8; 512];
        h[..9].copy_from_slice(INDEX_NAME);
        h[124..136].copy_from_slice(b"00000001750\0");
        h[156] = b'0';
        h[257..265].copy_from_slice(b"ustar\x0000");
        assert_eq!(index_member_size(&h), Some(1000));
        h[345] = b'x'; // x/.rk-index is not the root index
        assert_eq!(index_member_size(&h), None);
        h[345] = 0;
        h[264] = b'1';
        assert_eq!(index_member_size(&h), None);
        h[264] = b'0';
        h[9] = b'x';
        assert_eq!(index_member_size(&h), None);
        h[9] = 0;
        h[124..136].copy_from_slice(b"77777777777\0");
        assert_eq!(index_member_size(&h), None);
        h[124..136].copy_from_slice(b"0000000009\0\0");
        assert_eq!(index_member_size(&h), None);
        h[124..136].copy_from_slice(b"0001\0garbage");
        assert_eq!(index_member_size(&h), None);
    }

    #[test]
    fn indexed_directory_requires_available_inode_and_real_parent() {
        let mut vfs = crate::vfs::CowVfs::new(16);
        let mount = |vfs: &mut crate::vfs::CowVfs| {
            let blob = encode(&[(1, 0o755, "/tmp/parent/child", 0, 0, [0; 32])]);
            mount_index(vfs, parse_index(&blob, 0).unwrap())
        };
        vfs.set_max_inodes(0);
        assert!(mount(&mut vfs).is_err());
        vfs.set_max_inodes(4);
        vfs.write_file("/tmp", "parent", b"old").unwrap();
        assert!(mount(&mut vfs).is_err());
        assert_eq!(&*vfs.read_file("/tmp", "parent").unwrap(), b"old");
        vfs.unlink("/tmp", "parent").unwrap();
        assert_eq!(mount(&mut vfs), Ok(1));
        assert_eq!(mount(&mut vfs), Ok(1));
        assert!(vfs.is_dir("/tmp/parent", "child"));
    }

    #[test]
    fn roundtrip() {
        let blob = encode(&[
            (1, 0o755, "/bin", 0, 0, [0; 32]),
            (0, 0o755, "/bin/rustc", 9000, 3, [7; 32]),
        ]);
        let v = parse_index(&blob, 100).unwrap();
        assert_eq!(
            v,
            vec![
                IndexEntry::Dir {
                    path: "/bin".into(),
                    mode: 0o755
                },
                IndexEntry::File {
                    path: "/bin/rustc".into(),
                    mode: 0o755,
                    file: LazyFile {
                        lba: 103,
                        size: 9000,
                        sha256: [7; 32]
                    }
                }
            ]
        );
    }

    /// The only test touching the global backend/cache: a fake 2-window
    /// disk; good content pages in once and is then shared, corrupt content
    /// is EIO and never cached.
    #[test]
    fn load_verifies_and_shares() {
        let disk: Vec<u8> = (0..64 * 1024u32)
            .map(|i| (i * 7 + i / 4096) as u8)
            .collect();
        let d2 = disk.clone();
        set_backend(Backend {
            read: Box::new(move |lba, buf| {
                let off = lba as usize * 512;
                buf.copy_from_slice(d2.get(off..off + buf.len()).ok_or("oob")?);
                Ok(())
            }),
            max: 8192,
        });
        let (lba, size) = (3u64, 20_001usize);
        let body = &disk[lba as usize * 512..][..size];
        let good = LazyFile {
            lba,
            size: size as u64,
            sha256: Sha256::digest(body).into(),
        };
        let a = load(&good).unwrap();
        assert!(*a == *body);
        let b = load(&good).unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        let hits = CACHE_HITS.load(Relaxed);
        let failures = VERIFY_FAILS.load(Relaxed);
        for size in [0, good.size - 1, good.size + 1] {
            assert!(load(&LazyFile { size, ..good }).is_err());
        }
        assert_eq!(CACHE_HITS.load(Relaxed), hits);
        assert_eq!(VERIFY_FAILS.load(Relaxed), failures + 3);
        assert!(Arc::ptr_eq(&a, &load(&good).unwrap()));
        let bad = LazyFile {
            sha256: [0xAB; 32],
            ..good
        };
        let fails = VERIFY_FAILS.load(Relaxed);
        assert!(load(&bad).is_err());
        assert!(load(&bad).is_err());
        assert_eq!(VERIFY_FAILS.load(Relaxed), fails + 2);
        let oob = LazyFile {
            lba: 1 << 20,
            size: 10,
            sha256: [1; 32],
        };
        assert!(load(&oob).is_err());
    }

    #[test]
    fn rejects_corruption_without_panicking() {
        let blob = encode(&[(0, 0o644, "/a", 1, 1, [1; 32])]);
        let body = blob.len() - 32;
        for i in (12..16)
            .chain([HDR + 1, HDR + 6, HDR + 7])
            .chain(HDR + ENT_FIXED + 2..body)
        {
            let mut b = blob.clone();
            b[i] = 1;
            let sum = Sha256::digest(&b[..body]);
            b[body..].copy_from_slice(&sum);
            assert!(
                parse_index(&b, 0).is_err(),
                "nonzero reserved byte {i} accepted"
            );
        }
        for i in 0..blob.len() {
            let mut b = blob.clone();
            b[i] ^= 0x41;
            assert!(parse_index(&b, 0).is_err(), "flip at {i} accepted");
        }
        for n in 0..blob.len() {
            assert!(parse_index(&blob[..n], 0).is_err());
        }
        // A well-hashed blob with a hostile path or count is still refused.
        assert!(parse_index(&encode(&[(0, 0, "/../etc", 1, 1, [0; 32])]), 0).is_err());
        assert!(parse_index(&encode(&[(0, 0, "rel", 1, 1, [0; 32])]), 0).is_err());
        assert!(parse_index(&encode(&[(0, 0, "/ok\0suffix", 1, 1, [0; 32])]), 0).is_err());
        assert!(parse_index(&encode(&[(9, 0, "/x", 1, 1, [0; 32])]), 0).is_err());
        let mut b = encode(&[(0, 0, "/x", 1, 1, [0; 32])]);
        b[8] = 2;
        let body = b.len() - 32;
        let h: [u8; 32] = Sha256::digest(&b[..body]).into();
        b[body..].copy_from_slice(&h);
        assert!(parse_index(&b, 0).is_err());
    }
}

/// P3.1: `parse_entries` is a loop of `entry_hdr` steps plus `index_path_ok`;
/// each step is proved here (the whole loop with `Vec`/`String` exceeds CBMC's
/// 64 GiB budget). Together with `off < next` and `next <= round8(len)` these
/// give termination and containment for the whole walk; the `rk_index`
/// cargo-fuzz target covers the composition.
#[cfg(kani)]
mod kani_entry_proofs {
    use super::*;

    #[kani::proof]
    fn prove_tar_window_contains() {
        let w = TarWindow {
            start: kani::any(),
            sectors: kani::any(),
        };
        let lba: u64 = kani::any();
        let n: u64 = kani::any();
        let end = u128::from(w.start) + u128::from(w.sectors);
        assert_eq!(
            w.contains(lba, n),
            end <= u128::from(u64::MAX) && lba >= w.start && u128::from(lba) + u128::from(n) <= end
        );
    }

    #[kani::proof]
    fn prove_rk_index_padded_extent() {
        let base: u64 = kani::any();
        let rel: u64 = kani::any();
        let size: u64 = kani::any();
        let start = u128::from(base) + u128::from(rel);
        let pages = (u128::from(size) + 4095) / 4096;
        let max = u128::from(u64::MAX);
        let fits = start <= max && pages * 4096 <= max && start + pages * 8 <= max + 1;
        assert_eq!(
            file_start(base, rel, size).ok().map(u128::from),
            fits.then_some(start)
        );
    }

    #[kani::proof]
    #[kani::unwind(9)] // At most seven padding bytes, plus loop termination.
    fn prove_rk_index_entry_hdr_contained() {
        let blob: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= blob.len());
        let off: usize = kani::any();
        if let Ok(e) = entry_hdr(&blob[..len], off) {
            assert!(e.path.start == off + ENT_FIXED);
            assert!(e.path.start < e.path.end && e.path.end <= len);
            assert!(e.next > off && e.next % 8 == 0 && e.next <= len);
            assert!(e.mode <= 0o7777);
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_rk_index_path_ok_rejects_relative_and_dotdot() {
        let b: [u8; 4] = kani::any();
        if index_path_bytes_ok(&b) {
            assert!(b[0] == b'/');
            assert!(b[1] != 0 && b[2] != 0 && b[3] != 0);
            // No `..` component at any position: "/../", "//..".
            assert!(!(b[1] == b'.' && b[2] == b'.' && b[3] == b'/'));
            assert!(!(b[1] == b'/' && b[2] == b'.' && b[3] == b'.'));
        }
    }
}
