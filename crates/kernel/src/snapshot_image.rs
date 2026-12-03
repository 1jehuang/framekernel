//! Serialized live-snapshot image (ARCHITECTURE §5.4, phase 3).
//!
//! A frozen process tree becomes a self-contained byte image that another
//! boot (or another host) can thaw. Page contents are stored once per
//! distinct content (`CasDigest`), so a tree whose members share CoW frames,
//! or many images of one workload, store each page body once; all-zero pages
//! are elided entirely. Register images and other kernel-private records are
//! carried as opaque, length-bounded blobs: this module owns the container
//! format, `linux_abi` owns their meaning.
//!
//! Decoding never panics: truncated, oversized or inconsistent input is an
//! `ImageError`, and every length is bounded before anything is allocated.
//! `CasDigest` is a dedupe/integrity check against corruption, not a MAC:
//! images are produced and stored by the control plane, never by tenants.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cas::CasDigest;

const MAGIC: &[u8; 8] = b"RKSNAP\0\x01";
pub const PAGE: usize = 4096;
/// Bounds checked while decoding, before allocating.
pub const MAX_PROCS: usize = 1024;
pub const MAX_PAGES: usize = 1 << 22; // 16 GiB of mapped pages per process
pub const MAX_RECORDS: usize = 1 << 16;
pub const MAX_BLOB: usize = 1 << 16;
pub const MAX_PATH: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum ImageError {
    Truncated,
    BadMagic,
    TooLarge,
    BadUtf8,
    BadTag,
    /// A page names a body the image does not contain, or a body's digest
    /// does not match its contents.
    BadPage,
    /// A process's parent index does not name an earlier process.
    BadTree,
    TrailingBytes,
}

/// One user page of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageBody {
    Zero,
    Data(CasDigest),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmaRecord {
    pub start: u64,
    pub end: u64,
    pub flags: u64,
    /// File-backed mapping: VFS path and file offset of `start`.
    pub file: Option<(String, u64)>,
}

/// One frozen process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcImage {
    /// Index of its parent in `SnapImage::procs` (`None`: the tree root).
    pub parent: Option<u32>,
    pub vpid: i64,
    /// Kernel-private records (`linux_abi`): registers + XSAVE, threads,
    /// signal state, cursors, FD table. Each at most `MAX_BLOB` bytes.
    pub blobs: Vec<Vec<u8>>,
    pub vmas: Vec<VmaRecord>,
    /// `(page-aligned user vaddr, body)`, strictly increasing vaddrs.
    pub pages: Vec<(u64, PageBody)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SnapImage {
    /// CLOCK_MONOTONIC (as seen by the tree) at freeze.
    pub mono_ns: u64,
    /// Parents before children.
    pub procs: Vec<ProcImage>,
    /// Distinct non-zero page bodies.
    pub bodies: BTreeMap<CasDigest, Vec<u8>>,
}

impl SnapImage {
    /// Add page `vaddr` of process `proc` with contents `data` (dedupes).
    pub fn push_page(&mut self, proc: usize, vaddr: u64, data: &[u8; PAGE]) {
        let body = if data.iter().all(|&b| b == 0) {
            PageBody::Zero
        } else {
            let d = CasDigest::of(data);
            self.bodies.entry(d).or_insert_with(|| data.to_vec());
            PageBody::Data(d)
        };
        self.procs[proc].pages.push((vaddr, body));
    }

    /// Contents of `body` (`None` for a zero page).
    pub fn body(&self, body: &PageBody) -> Option<&[u8]> {
        match body {
            PageBody::Zero => None,
            PageBody::Data(d) => self.bodies.get(d).map(Vec::as_slice),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::with_capacity(64 + self.bodies.len() * (PAGE + 32));
        w.extend_from_slice(MAGIC);
        put(&mut w, self.mono_ns);
        put(&mut w, self.bodies.len() as u64);
        for (d, data) in &self.bodies {
            for x in d.0 {
                put(&mut w, x);
            }
            w.extend_from_slice(data);
        }
        put(&mut w, self.procs.len() as u64);
        for p in &self.procs {
            put(&mut w, p.parent.map_or(u64::MAX, u64::from));
            put(&mut w, p.vpid as u64);
            put(&mut w, p.blobs.len() as u64);
            for b in &p.blobs {
                put_bytes(&mut w, b);
            }
            put(&mut w, p.vmas.len() as u64);
            for v in &p.vmas {
                put(&mut w, v.start);
                put(&mut w, v.end);
                put(&mut w, v.flags);
                match &v.file {
                    None => w.push(0),
                    Some((path, off)) => {
                        w.push(1);
                        put_bytes(&mut w, path.as_bytes());
                        put(&mut w, *off);
                    }
                }
            }
            put(&mut w, p.pages.len() as u64);
            for (va, body) in &p.pages {
                put(&mut w, *va);
                match body {
                    PageBody::Zero => w.push(0),
                    PageBody::Data(d) => {
                        w.push(1);
                        for x in d.0 {
                            put(&mut w, x);
                        }
                    }
                }
            }
        }
        w
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ImageError> {
        let mut r = Reader { b: bytes };
        if r.take(8)? != MAGIC {
            return Err(ImageError::BadMagic);
        }
        let mono_ns = r.u64()?;
        let nbodies = r.count(r.b.len() / (32 + PAGE))?;
        let mut bodies = BTreeMap::new();
        for _ in 0..nbodies {
            let d = r.digest()?;
            let data = r.take(PAGE)?;
            if CasDigest::of(data) != d || bodies.insert(d, data.to_vec()).is_some() {
                return Err(ImageError::BadPage);
            }
        }
        let nprocs = r.count(MAX_PROCS)?;
        let mut procs = Vec::with_capacity(nprocs);
        for i in 0..nprocs {
            let parent = match r.u64()? {
                u64::MAX => None,
                x if (x as usize) < i => Some(x as u32),
                _ => return Err(ImageError::BadTree),
            };
            if (parent.is_none()) != (i == 0) {
                return Err(ImageError::BadTree);
            }
            let vpid = r.u64()? as i64;
            let nblobs = r.count(MAX_RECORDS)?;
            let mut blobs = Vec::with_capacity(nblobs.min(64));
            for _ in 0..nblobs {
                blobs.push(r.bytes(MAX_BLOB)?.to_vec());
            }
            let nvmas = r.count(MAX_RECORDS)?;
            let mut vmas = Vec::with_capacity(nvmas.min(1024));
            for _ in 0..nvmas {
                let (start, end, flags) = (r.u64()?, r.u64()?, r.u64()?);
                let file = match r.u8()? {
                    0 => None,
                    1 => {
                        let path = core::str::from_utf8(r.bytes(MAX_PATH)?)
                            .map_err(|_| ImageError::BadUtf8)?;
                        Some((String::from(path), r.u64()?))
                    }
                    _ => return Err(ImageError::BadTag),
                };
                vmas.push(VmaRecord {
                    start,
                    end,
                    flags,
                    file,
                });
            }
            let npages = r.count(MAX_PAGES)?;
            let mut pages = Vec::with_capacity(npages.min(r.b.len() / 9));
            let mut last: Option<u64> = None;
            for _ in 0..npages {
                let va = r.u64()?;
                if va % PAGE as u64 != 0 || last.is_some_and(|l| va <= l) {
                    return Err(ImageError::BadPage);
                }
                last = Some(va);
                let body = match r.u8()? {
                    0 => PageBody::Zero,
                    1 => {
                        let d = r.digest()?;
                        if !bodies.contains_key(&d) {
                            return Err(ImageError::BadPage);
                        }
                        PageBody::Data(d)
                    }
                    _ => return Err(ImageError::BadTag),
                };
                pages.push((va, body));
            }
            procs.push(ProcImage {
                parent,
                vpid,
                blobs,
                vmas,
                pages,
            });
        }
        if !r.b.is_empty() {
            return Err(ImageError::TrailingBytes);
        }
        Ok(SnapImage {
            mono_ns,
            procs,
            bodies,
        })
    }
}

fn put(w: &mut Vec<u8>, x: u64) {
    w.extend_from_slice(&x.to_le_bytes());
}

fn put_bytes(w: &mut Vec<u8>, b: &[u8]) {
    put(w, b.len() as u64);
    w.extend_from_slice(b);
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ImageError> {
        if self.b.len() < n {
            return Err(ImageError::Truncated);
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        Ok(h)
    }
    fn u8(&mut self) -> Result<u8, ImageError> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64, ImageError> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }
    /// A count bounded by `max` (and by the bytes left, at >= 1 byte each).
    fn count(&mut self, max: usize) -> Result<usize, ImageError> {
        let n = self.u64()?;
        if n > max as u64 {
            return Err(ImageError::TooLarge);
        }
        if n > self.b.len() as u64 {
            return Err(ImageError::Truncated);
        }
        Ok(n as usize)
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8], ImageError> {
        let n = self.count(max)?;
        self.take(n)
    }
    fn digest(&mut self) -> Result<CasDigest, ImageError> {
        Ok(CasDigest([
            self.u64()?,
            self.u64()?,
            self.u64()?,
            self.u64()?,
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> SnapImage {
        let mut img = SnapImage {
            mono_ns: 123_456_789,
            ..Default::default()
        };
        for (i, parent) in [None, Some(0)].into_iter().enumerate() {
            img.procs.push(ProcImage {
                parent,
                vpid: 3000 + i as i64,
                blobs: vec![vec![1, 2, 3], vec![]],
                vmas: vec![
                    VmaRecord {
                        start: 0x40_0000,
                        end: 0x40_2000,
                        flags: 5,
                        file: Some((String::from("/bin/x"), 0x1000)),
                    },
                    VmaRecord {
                        start: 0x7fff_0000,
                        end: 0x8000_0000,
                        flags: 3,
                        file: None,
                    },
                ],
                pages: Vec::new(),
            });
            let mut a = [0u8; PAGE];
            a[7] = 0xaa;
            img.push_page(i, 0x40_0000, &a);
            img.push_page(i, 0x40_1000, &[0; PAGE]);
            a[8] = i as u8 + 1;
            img.push_page(i, 0x7fff_0000, &a);
        }
        img
    }

    #[test]
    fn roundtrip_and_dedupe() {
        let img = sample();
        // Page 0x400000 is identical in both processes; zero pages elided.
        assert_eq!(img.bodies.len(), 3);
        assert_eq!(img.procs[1].pages[1].1, PageBody::Zero);
        let bytes = img.encode();
        let back = SnapImage::decode(&bytes).unwrap();
        assert_eq!(back, img);
        assert_eq!(back.body(&back.procs[0].pages[0].1).unwrap()[7], 0xaa);
    }

    #[test]
    fn every_truncation_and_trailing_byte_is_an_error() {
        let bytes = sample().encode();
        for n in 0..bytes.len() {
            assert!(SnapImage::decode(&bytes[..n]).is_err(), "prefix {n}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(SnapImage::decode(&long), Err(ImageError::TrailingBytes));
    }

    #[test]
    fn corruption_is_detected_without_panicking() {
        let bytes = sample().encode();
        // Flip each byte in turn: decode must return (Ok or Err), never panic,
        // and a flipped page body must fail its digest.
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x5a;
            let _ = SnapImage::decode(&b);
        }
        let mut b = bytes.clone();
        b[8 + 8 + 8 + 32 + 7] ^= 1; // first body's byte 7
        assert_eq!(SnapImage::decode(&b), Err(ImageError::BadPage));
    }

    #[test]
    fn bad_tree_and_huge_counts_rejected() {
        let mut img = sample();
        img.procs[1].parent = Some(1);
        assert_eq!(SnapImage::decode(&img.encode()), Err(ImageError::BadTree));
        let mut b = MAGIC.to_vec();
        put(&mut b, 0);
        put(&mut b, 0);
        put(&mut b, u64::MAX); // procs
        assert_eq!(SnapImage::decode(&b), Err(ImageError::TooLarge));
    }
}
