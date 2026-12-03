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
    if body < HDR || count > (body - HDR) / ENT_FIXED {
        return Err("rk-index: entry count exceeds body");
    }
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| "rk-index: OOM")?;
    let mut off = HDR;
    for _ in 0..count {
        if off.checked_add(ENT_FIXED).is_none_or(|e| e > body) {
            return Err("rk-index: truncated entry");
        }
        let kind = blob[off];
        let mode = le(blob, off + 2, 2) as u16 & 0o7777;
        let plen = le(blob, off + 4, 2) as usize;
        let size = le(blob, off + 8, 8);
        let rel = le(blob, off + 16, 8);
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&blob[off + 24..off + 56]);
        let pend = off + ENT_FIXED + plen;
        if plen == 0 || pend > body {
            return Err("rk-index: bad path length");
        }
        let path = core::str::from_utf8(&blob[off + ENT_FIXED..pend])
            .map_err(|_| "rk-index: path not UTF-8")?;
        if !path.starts_with('/') || path.split('/').any(|c| c == "..") {
            return Err("rk-index: path not absolute");
        }
        let path = String::from(path);
        out.push(match kind {
            0 => {
                let lba = tar_lba.checked_add(rel).ok_or("rk-index: LBA overflow")?;
                size.checked_add(511).ok_or("rk-index: size overflow")?;
                IndexEntry::File {
                    path,
                    mode,
                    file: LazyFile {
                        lba,
                        size,
                        sha256: sha,
                    },
                }
            }
            1 => IndexEntry::Dir { path, mode },
            _ => return Err("rk-index: unknown kind"),
        });
        off = (pend + 7) & !7;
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
    if &hdr[..name_end] != INDEX_NAME || &hdr[257..262] != b"ustar" || !matches!(hdr[156], 0 | b'0')
    {
        return None;
    }
    let mut size = 0usize;
    for &c in hdr[124..136].iter().skip_while(|&&c| c == b' ') {
        match c {
            b'0'..=b'7' => size = size.checked_mul(8)?.checked_add(usize::from(c - b'0'))?,
            0 | b' ' => break,
            _ => return None,
        }
    }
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
            IndexEntry::Dir { path, .. } | IndexEntry::File { path, .. } => path.clone(),
        };
        for (i, _) in path.match_indices('/').skip(1) {
            let _ = vfs.mkdir("/", &path[..i]);
        }
        match e {
            // Same as the eager tar mount: directories get the default
            // mode (tar dir modes are not applied by `tarfs::mount_tar`).
            IndexEntry::Dir { path, .. } => {
                let _ = vfs.mkdir("/", &path);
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
    let win = (b.max / 4096).max(1) * 4096;
    let mut buf = Vec::new();
    buf.try_reserve_exact(win.min(size.div_ceil(4096) * 4096).max(4096))
        .map_err(|_| ())?;
    buf.resize(buf.capacity() / 4096 * 4096, 0);
    let mut out = FileData::new();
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
        assert_eq!(parse_entries(&blob[..body], 1, 0).map(|v| v.len()), Ok(1));
    }

    #[test]
    fn index_member_header() {
        let mut h = [0u8; 512];
        h[..9].copy_from_slice(INDEX_NAME);
        h[124..136].copy_from_slice(b"00000001750\0");
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar\0");
        assert_eq!(index_member_size(&h), Some(1000));
        h[9] = b'x';
        assert_eq!(index_member_size(&h), None);
        h[9] = 0;
        h[124..136].copy_from_slice(b"77777777777\0");
        assert_eq!(index_member_size(&h), None);
        h[124..136].copy_from_slice(b"0000000009\0\0");
        assert_eq!(index_member_size(&h), None);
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
        assert!(parse_index(&encode(&[(9, 0, "/x", 1, 1, [0; 32])]), 0).is_err());
        let mut b = encode(&[(0, 0, "/x", 1, 1, [0; 32])]);
        b[8] = 2;
        let body = b.len() - 32;
        let h: [u8; 32] = Sha256::digest(&b[..body]).into();
        b[body..].copy_from_slice(&h);
        assert!(parse_index(&b, 0).is_err());
    }
}

/// P3.1: the `.rk-index` decoders never panic on arbitrary bytes. SHA-256
/// is out of CBMC's reach, so `parse_entries` (everything after the
/// checksum) is checked on its own; the checksum is a trust boundary only
/// for authenticity, not for memory safety.
#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn prove_rk_index_entries_panic_free_and_contained() {
        let buf: [u8; 88] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        if let Ok(v) = parse_entries(&buf[..len], kani::any(), kani::any()) {
            assert!(v.len() <= len / ENT_FIXED);
            for e in &v {
                let (IndexEntry::Dir { path, .. } | IndexEntry::File { path, .. }) = e;
                assert!(path.starts_with('/'));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(101)]
    fn prove_rk_index_member_size_panic_free_and_bounded() {
        let mut hdr = [0u8; 512];
        hdr[..9].copy_from_slice(INDEX_NAME);
        hdr[257..262].copy_from_slice(b"ustar");
        let size: [u8; 12] = kani::any();
        hdr[124..136].copy_from_slice(&size);
        hdr[156] = kani::any();
        if let Some(n) = index_member_size(&hdr) {
            assert!(n <= 256 << 20);
        }
    }
}
