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

/// v3: per-process/thread register blobs gained a GS.base word (image_io
/// `REG_WORDS`). v2 images still decode, flagged `v2_regs`.
const MAGIC: &[u8; 8] = b"RKSNAP\0\x03";
/// v4: a mandatory, length-prefixed portable workspace after the process tree.
/// Older decoders must not silently discard it and restore unrelated files.
const MAGIC_V4: &[u8; 8] = b"RKSNAP\0\x04";
const MAGIC_V2: &[u8; 8] = b"RKSNAP\0\x02";
pub const PAGE: usize = 4096;
/// Bounds checked while decoding, before allocating.
pub const MAX_PROCS: usize = 1024;
pub const MAX_PAGES: usize = 1 << 22; // 16 GiB of mapped pages per process
pub const MAX_RECORDS: usize = 1 << 16;
pub const MAX_BLOB: usize = 1 << 24;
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
    /// A field a tenant could not have produced through the syscall ABI
    /// (kernel addresses, overlapping or unaligned VMAs, unknown protection,
    /// pages outside every VMA).
    Invalid,
}

pub const PROT_RO: u64 = 0;
pub const PROT_RW: u64 = 1;
pub const PROT_RX: u64 = 2;
/// No-access VMA (Linux PROT_NONE). Restored with no present bit, so faults
/// and usercopy are denied; never decoded as executable.
pub const PROT_NONE: u64 = 3;

/// Restore coalesces adjacent file pages using the exclusive file end.
/// Reject spans whose end would wrap even when the start is page-aligned.
pub(crate) fn file_span_fits(off: u64, len: u64) -> bool {
    off % PAGE as u64 == 0 && off.checked_add(len).is_some()
}

/// Look up a nonempty shared mapping after `validate_user` has established
/// sorted, disjoint VMAs. Only the last VMA starting at or before `start`
/// can contain the mapping, including when two VMAs are adjacent.
pub(crate) fn contains_mapping(vmas: &[VmaRecord], start: u64, end: u64) -> bool {
    let n = vmas.partition_point(|v| v.start <= start);
    start < end && n != 0 && end <= vmas[n - 1].end
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn prove_shared_mapping_lookup() {
    let vmas: [VmaRecord; 3] = core::array::from_fn(|_| VmaRecord {
        start: kani::any(),
        end: kani::any(),
        flags: 0,
        file: None,
    });
    let n: usize = kani::any();
    kani::assume(n <= vmas.len());
    let vs = &vmas[..n];
    kani::assume(vs.iter().all(|v| v.start < v.end));
    kani::assume(vs.windows(2).all(|p| p[0].end <= p[1].start));
    let start: u64 = kani::any();
    let end: u64 = kani::any();
    let expected = start < end && vs.iter().any(|v| v.start <= start && end <= v.end);
    assert_eq!(contains_mapping(vs, start, end), expected);
}

impl ProcImage {
    /// Re-validate every address-space field as untrusted user input:
    /// page-aligned, non-empty, sorted, non-overlapping VMAs inside
    /// `[user_min, user_max)` with a known protection and an absolute file
    /// path, and every page inside a VMA. Runs even on authenticated images.
    pub fn validate_user(&self, user_min: u64, user_max: u64) -> Result<(), ImageError> {
        let page = PAGE as u64;
        let mut prev_end = user_min;
        for v in &self.vmas {
            let ok = v.start % page == 0
                && v.end % page == 0
                && v.start < v.end
                && v.start >= prev_end
                && v.end <= user_max
                && v.flags <= PROT_NONE
                && v.file.as_ref().is_none_or(|(p, off)| {
                    p.starts_with('/') && file_span_fits(*off, v.end - v.start)
                });
            if !ok {
                return Err(ImageError::Invalid);
            }
            prev_end = v.end;
        }
        // Pages are strictly increasing (decode checks), so one merge pass.
        let mut vi = 0;
        for &(va, _) in &self.pages {
            while vi < self.vmas.len() && self.vmas[vi].end <= va {
                vi += 1;
            }
            if vi == self.vmas.len() || va < self.vmas[vi].start {
                return Err(ImageError::Invalid);
            }
        }
        Ok(())
    }
}

/// Builds an image's VMA list by painting `[start, end)` ranges with a
/// protection code, later paints winning (newer kernel VMAs over older ones,
/// then each resident page's real PTE protection). Yields sorted,
/// non-overlapping, coalesced anonymous [`VmaRecord`]s.
#[derive(Default)]
pub struct VmaPainter {
    /// start -> (end, prot), non-overlapping.
    segs: BTreeMap<u64, (u64, u64)>,
}

impl VmaPainter {
    pub fn paint(&mut self, start: u64, end: u64, prot: u64) {
        if start >= end {
            return;
        }
        // Already exactly covered with this protection (the common case for
        // resident pages): nothing to do.
        if let Some((_, &(e, p))) = self.segs.range(..=start).next_back() {
            if e >= end && p == prot {
                return;
            }
        }
        let hits: Vec<(u64, u64, u64)> = self
            .segs
            .range(..end)
            .rev()
            .take_while(|(_, (e, _))| *e > start)
            .map(|(&s, &(e, p))| (s, e, p))
            .collect();
        for (s, e, p) in hits {
            self.segs.remove(&s);
            if s < start {
                self.segs.insert(s, (start, p));
            }
            if e > end {
                self.segs.insert(end, (e, p));
            }
        }
        self.segs.insert(start, (end, prot));
    }

    /// Protection at `addr`, if painted.
    pub fn prot_at(&self, addr: u64) -> Option<u64> {
        let (_, &(e, p)) = self.segs.range(..=addr).next_back()?;
        (addr < e).then_some(p)
    }

    pub fn finish(self) -> Vec<VmaRecord> {
        let mut out: Vec<VmaRecord> = Vec::with_capacity(self.segs.len());
        for (s, (e, p)) in self.segs {
            match out.last_mut() {
                Some(l) if l.end == s && l.flags == p => l.end = e,
                _ => out.push(VmaRecord {
                    start: s,
                    end: e,
                    flags: p,
                    file: None,
                }),
            }
        }
        out
    }
}

/// One user page of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageBody {
    Zero,
    Data(CasDigest),
    /// Unmodified page of `SnapImage::files[file]` at byte offset `off`
    /// (page aligned, inside the file): not stored, rebuilt on import from
    /// the importer's VFS after checking the whole file's digest.
    File {
        file: u32,
        off: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmaRecord {
    pub start: u64,
    pub end: u64,
    /// Protection code: [`PROT_RO`], [`PROT_RW`], [`PROT_RX`] or [`PROT_NONE`] (never raw
    /// page-table bits).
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
    /// Files `PageBody::File` pages come from: absolute VFS path and the
    /// digest of the whole file's contents at freeze.
    pub files: Vec<(String, CasDigest)>,
    /// Authenticated portable VFS bytes. Absent only in legacy v2/v3 images.
    pub workspace: Option<Vec<u8>>,
    /// Decoded from a v2 image: register blobs have no GS.base word.
    /// Encoding preserves it (same bytes back), workspace exports use v4.
    pub v2_regs: bool,
}

/// Store `data` under digest `d` in an image body table. An existing body
/// is shared only if its bytes are identical (`cas_admit::same_bytes`): a
/// digest match alone never aliases two pages. `false` on a collision.
#[must_use]
pub fn put_body(
    bodies: &mut alloc::collections::BTreeMap<CasDigest, Vec<u8>>,
    d: CasDigest,
    data: &[u8],
) -> bool {
    match bodies.get(&d) {
        Some(b) => crate::cas_admit::same_bytes(b, data),
        None => {
            bodies.insert(d, data.to_vec());
            true
        }
    }
}

fn wire_total(total: usize, chunk: usize, limit: usize) -> Option<usize> {
    total.checked_add(chunk).filter(|n| *n <= limit)
}

#[cfg(kani)]
#[kani::proof]
fn prove_wire_total_composes_with_trailer() {
    let (trailer, a, b, limit): (usize, usize, usize, usize) = kani::any();
    let actual = wire_total(trailer, a, limit).and_then(|n| wire_total(n, b, limit));
    // Three x86_64 lengths fit in u128, even when their native sum wraps.
    let mathematical = trailer as u128 + a as u128 + b as u128;
    assert_eq!(
        actual,
        (mathematical <= limit as u128).then_some(mathematical as usize)
    );
}

impl SnapImage {
    /// Add page `vaddr` of process `proc` with contents `data` (dedupes
    /// onto identical bytes only). `false`: digest collision, image refused.
    #[must_use]
    pub fn push_page(&mut self, proc: usize, vaddr: u64, data: &[u8; PAGE]) -> bool {
        let body = if data.iter().all(|&b| b == 0) {
            PageBody::Zero
        } else {
            let d = CasDigest::image_key(data);
            if !put_body(&mut self.bodies, d, data) {
                return false;
            }
            PageBody::Data(d)
        };
        self.procs[proc].pages.push((vaddr, body));
        true
    }

    /// Index of file `path` with contents `digest` in `files` (added once).
    pub fn file_index(&mut self, path: &str, digest: CasDigest) -> u32 {
        if let Some(i) = self
            .files
            .iter()
            .position(|(p, d)| p == path && *d == digest)
        {
            return i as u32;
        }
        self.files.push((String::from(path), digest));
        (self.files.len() - 1) as u32
    }

    /// Contents of `body` (`None` for a zero page or a file page).
    pub fn body(&self, body: &PageBody) -> Option<&[u8]> {
        match body {
            PageBody::Zero | PageBody::File { .. } => None,
            PageBody::Data(d) => self.bodies.get(d).map(Vec::as_slice),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        self.encode_bounded(usize::MAX, 0)
            .expect("snapshot encoding allocation")
    }

    /// Preflight the actual wire traversal before allocating. Reserve room for
    /// a caller-supplied trailer so sealing need not grow the body allocation.
    pub(crate) fn encode_bounded(&self, limit: usize, trailer: usize) -> Option<Vec<u8>> {
        let mut total = trailer;
        self.emit(|chunk| {
            total = wire_total(total, chunk.len(), limit)?;
            Some(())
        })?;
        let mut out = Vec::new();
        out.try_reserve_exact(total).ok()?;
        self.emit(|chunk| {
            out.extend_from_slice(chunk);
            Some(())
        })?;
        Some(out)
    }

    fn emit(&self, mut emit: impl FnMut(&[u8]) -> Option<()>) -> Option<()> {
        fn word(emit: &mut impl FnMut(&[u8]) -> Option<()>, x: u64) -> Option<()> {
            emit(&x.to_le_bytes())
        }
        fn bytes(emit: &mut impl FnMut(&[u8]) -> Option<()>, b: &[u8]) -> Option<()> {
            word(emit, b.len() as u64)?;
            emit(b)
        }
        emit(if self.workspace.is_some() {
            MAGIC_V4
        } else if self.v2_regs {
            MAGIC_V2
        } else {
            MAGIC
        })?;
        word(&mut emit, self.mono_ns)?;
        word(&mut emit, self.bodies.len() as u64)?;
        for (d, data) in &self.bodies {
            for x in d.0 {
                word(&mut emit, x)?;
            }
            emit(data)?;
        }
        word(&mut emit, self.files.len() as u64)?;
        for (path, d) in &self.files {
            bytes(&mut emit, path.as_bytes())?;
            for x in d.0 {
                word(&mut emit, x)?;
            }
        }
        word(&mut emit, self.procs.len() as u64)?;
        for p in &self.procs {
            word(&mut emit, p.parent.map_or(u64::MAX, u64::from))?;
            word(&mut emit, p.vpid as u64)?;
            word(&mut emit, p.blobs.len() as u64)?;
            for b in &p.blobs {
                bytes(&mut emit, b)?;
            }
            word(&mut emit, p.vmas.len() as u64)?;
            for v in &p.vmas {
                word(&mut emit, v.start)?;
                word(&mut emit, v.end)?;
                word(&mut emit, v.flags)?;
                match &v.file {
                    None => emit(&[0])?,
                    Some((path, off)) => {
                        emit(&[1])?;
                        bytes(&mut emit, path.as_bytes())?;
                        word(&mut emit, *off)?;
                    }
                }
            }
            word(&mut emit, p.pages.len() as u64)?;
            for (va, body) in &p.pages {
                word(&mut emit, *va)?;
                match body {
                    PageBody::Zero => emit(&[0])?,
                    PageBody::Data(d) => {
                        emit(&[1])?;
                        for x in d.0 {
                            word(&mut emit, x)?;
                        }
                    }
                    PageBody::File { file, off } => {
                        emit(&[2])?;
                        word(&mut emit, u64::from(*file))?;
                        word(&mut emit, *off)?;
                    }
                }
            }
        }
        if let Some(delta) = &self.workspace {
            bytes(&mut emit, delta)?;
        }
        Some(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ImageError> {
        Self::decode_with_proc_limit(bytes, MAX_PROCS)
    }

    pub(crate) fn decode_with_proc_limit(
        bytes: &[u8],
        max_procs: usize,
    ) -> Result<Self, ImageError> {
        let mut r = Reader { b: bytes };
        let magic = r.take(8)?;
        let v2_regs = magic == MAGIC_V2;
        if magic != MAGIC && magic != MAGIC_V4 && !v2_regs {
            return Err(ImageError::BadMagic);
        }
        let mono_ns = r.u64()?;
        let nbodies = r.count(r.b.len() / (32 + PAGE))?;
        let mut bodies = BTreeMap::new();
        for _ in 0..nbodies {
            let d = digest(&mut r)?;
            let data = r.take(PAGE)?;
            if CasDigest::image_key(data) != d || bodies.insert(d, data.to_vec()).is_some() {
                return Err(ImageError::BadPage);
            }
        }
        let files = decode_files(&mut r)?;
        let nprocs = r.count(max_procs.min(MAX_PROCS))?;
        // Even an empty process needs parent, vpid, and three section counts.
        // Check the wire budget before reserving storage or parsing any tree.
        if !proc_table_fits(nprocs, r.b.len()) {
            return Err(ImageError::Truncated);
        }
        let mut procs = Vec::with_capacity(nprocs);
        for i in 0..nprocs {
            let (parent, vpid) = decode_proc_header(&mut r, i)?;
            let blobs = decode_blobs(&mut r)?;
            let vmas = decode_vmas(&mut r)?;
            let pages = decode_pages(&mut r, &bodies, files.len())?;
            procs.push(ProcImage {
                parent,
                vpid,
                blobs,
                vmas,
                pages,
            });
        }
        let workspace = if magic == MAGIC_V4 {
            Some(r.bytes(MAX_BLOB)?.to_vec())
        } else {
            None
        };
        if !r.b.is_empty() {
            return Err(ImageError::TrailingBytes);
        }
        Ok(SnapImage {
            mono_ns,
            procs,
            bodies,
            files,
            v2_regs,
            workspace,
        })
    }
}

/// Minimum wire size, independent of the optional child section payloads.
pub(crate) fn proc_table_fits(count: usize, remaining: usize) -> bool {
    count <= remaining / (5 * 8)
}

#[cfg(test)]
fn put(w: &mut Vec<u8>, x: u64) {
    w.extend_from_slice(&x.to_le_bytes());
}

/// Header of process record `i` (parent index < i, root only at 0).
/// Kani: `prove_snapshot_proc_header_step`.
pub(crate) fn decode_proc_header(
    r: &mut Reader<'_>,
    i: usize,
) -> Result<(Option<u32>, i64), ImageError> {
    let parent = match r.u64()? {
        u64::MAX => None,
        x if (x as usize) < i => Some(x as u32),
        _ => return Err(ImageError::BadTree),
    };
    if (parent.is_none()) != (i == 0) {
        return Err(ImageError::BadTree);
    }
    Ok((parent, r.u64()? as i64))
}

// Section decoders, split out of `SnapImage::decode` so each has its own
// Kani harness (proofs.rs). Behaviour is identical to the inline code.

fn section_count<const WIDTH: usize>(r: &mut Reader<'_>, max: usize) -> Result<usize, ImageError> {
    let n = r.count(max)?;
    if n > r.b.len() / WIDTH {
        return Err(ImageError::Truncated);
    }
    Ok(n)
}

pub(crate) fn decode_files(r: &mut Reader<'_>) -> Result<Vec<(String, CasDigest)>, ImageError> {
    let nfiles = section_count::<41>(r, MAX_RECORDS)?; // length, at least '/', digest
    seq(records(r, nfiles, 256, (), |b, ()| {
        let mut r = Reader { b };
        Ok((decode_file_entry(&mut r)?, (), r.b))
    }))
}

/// UTF-8 check for decoded paths. Kani step harnesses stub this with a
/// nondeterministic Ok/Err (libcore's validator is a trust assumption, see
/// P0-VERIFICATION); the unstubbed variants run under `--cfg rk_kani_long`.
pub(crate) fn utf8(b: &[u8]) -> Result<&str, ImageError> {
    core::str::from_utf8(b).map_err(|_| ImageError::BadUtf8)
}

/// One `files` record. Kani: `prove_snapshot_file_entry_step`.
pub(crate) fn decode_file_entry(r: &mut Reader<'_>) -> Result<(String, CasDigest), ImageError> {
    let path = utf8(r.bytes(MAX_PATH)?)?;
    if !path.starts_with('/') {
        return Err(ImageError::Invalid);
    }
    Ok((String::from(path), digest(r)?))
}

pub(crate) fn decode_blobs(r: &mut Reader<'_>) -> Result<Vec<Vec<u8>>, ImageError> {
    let nblobs = section_count::<8>(r, MAX_RECORDS)?; // empty blob still has a length
    seq(records(r, nblobs, 64, (), |b, ()| {
        let mut r = Reader { b };
        Ok((decode_blob(&mut r)?, (), r.b))
    }))
}

/// One blob record. Kani: `prove_snapshot_blob_step`.
pub(crate) fn decode_blob(r: &mut Reader<'_>) -> Result<Vec<u8>, ImageError> {
    Ok(r.bytes(MAX_BLOB)?.to_vec())
}

pub(crate) fn decode_vmas(r: &mut Reader<'_>) -> Result<Vec<VmaRecord>, ImageError> {
    let nvmas = section_count::<25>(r, MAX_RECORDS)?; // three words and file tag
    seq(records(r, nvmas, 1024, (), |b, ()| {
        let mut r = Reader { b };
        Ok((decode_vma(&mut r)?, (), r.b))
    }))
}

/// One VMA record. Kani: `prove_snapshot_vma_step`.
pub(crate) fn decode_vma(r: &mut Reader<'_>) -> Result<VmaRecord, ImageError> {
    let (start, end, flags) = (r.u64()?, r.u64()?, r.u64()?);
    let file = match r.u8()? {
        0 => None,
        1 => {
            let path = utf8(r.bytes(MAX_PATH)?)?;
            Some((String::from(path), r.u64()?))
        }
        _ => return Err(ImageError::BadTag),
    };
    Ok(VmaRecord {
        start,
        end,
        flags,
        file,
    })
}

pub(crate) fn decode_pages(
    r: &mut Reader<'_>,
    bodies: &BTreeMap<CasDigest, Vec<u8>>,
    nfiles: usize,
) -> Result<Vec<(u64, PageBody)>, ImageError> {
    let npages = section_count::<9>(r, MAX_PAGES)?; // address and zero-page tag
    let cap = r.b.len() / 9;
    seq(records(r, npages, cap, None, |b, mut last| {
        let mut r = Reader { b };
        Ok((decode_page(&mut r, &mut last, bodies, nfiles)?, last, r.b))
    }))
}

/// One page record; `last` is the previous VA (strictly increasing).
/// Kani: `prove_snapshot_page_step`.
pub(crate) fn decode_page(
    r: &mut Reader<'_>,
    last: &mut Option<u64>,
    bodies: &BTreeMap<CasDigest, Vec<u8>>,
    nfiles: usize,
) -> Result<(u64, PageBody), ImageError> {
    let va = r.u64()?;
    if va % PAGE as u64 != 0 || last.is_some_and(|l| va <= l) {
        return Err(ImageError::BadPage);
    }
    *last = Some(va);
    let body = match r.u8()? {
        0 => PageBody::Zero,
        1 => {
            let d = digest(r)?;
            if !bodies.contains_key(&d) {
                return Err(ImageError::BadPage);
            }
            PageBody::Data(d)
        }
        2 => {
            let (file, off) = (r.u64()?, r.u64()?);
            if file >= nfiles as u64 || !file_span_fits(off, PAGE as u64) {
                return Err(ImageError::BadPage);
            }
            PageBody::File {
                file: file as u32,
                off,
            }
        }
        _ => return Err(ImageError::BadTag),
    };
    Ok((va, body))
}

pub(crate) use crate::snapshot_reader::{ReadErr, Reader, SeqErr, records};

/// A [`records`] result as an image result. `Stall` cannot happen (every
/// record is at least 8 bytes) and is reported as truncation.
fn seq<T>(r: Result<Vec<T>, SeqErr<ImageError>>) -> Result<Vec<T>, ImageError> {
    r.map_err(|e| match e {
        SeqErr::Step(e) => e,
        SeqErr::Stall => ImageError::Truncated,
    })
}

impl From<ReadErr> for ImageError {
    fn from(e: ReadErr) -> Self {
        match e {
            ReadErr::Truncated => ImageError::Truncated,
            ReadErr::TooLarge => ImageError::TooLarge,
        }
    }
}

/// A 32-byte `CasDigest` (four verified `u64` reads).
fn digest(r: &mut Reader<'_>) -> Result<CasDigest, ImageError> {
    Ok(CasDigest([r.u64()?, r.u64()?, r.u64()?, r.u64()?]))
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
                        flags: PROT_RX,
                        file: Some((String::from("/bin/x"), 0x1000)),
                    },
                    VmaRecord {
                        start: 0x7fff_0000,
                        end: 0x8000_0000,
                        flags: PROT_RW,
                        file: None,
                    },
                ],
                pages: Vec::new(),
            });
            let mut a = [0u8; PAGE];
            a[7] = 0xaa;
            assert!(img.push_page(i, 0x40_0000, &a));
            assert!(img.push_page(i, 0x40_1000, &[0; PAGE]));
            a[8] = i as u8 + 1;
            assert!(img.push_page(i, 0x7fff_0000, &a));
            let f = img.file_index("/bin/x", CasDigest::of(b"x"));
            img.procs[i].pages.push((
                0x7fff_1000,
                PageBody::File {
                    file: f,
                    off: 0x2000,
                },
            ));
        }
        img
    }

    #[test]
    fn bounded_encode_accounts_for_workspace_and_seal_trailer() {
        let mut img = sample();
        img.workspace = Some(alloc::vec![19; 513]);
        let wire = img.encode();
        let total = wire.len() + 40;
        assert!(img.encode_bounded(total - 1, 40).is_none());
        assert!(img.encode_bounded(usize::MAX, usize::MAX).is_none());
        let bounded = img.encode_bounded(total, 40).unwrap();
        assert_eq!(bounded, wire);
        assert!(bounded.capacity() >= total);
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
        // One shared file entry; file pages carry no body.
        assert_eq!(back.files.len(), 1);
        assert_eq!(back.body(&back.procs[1].pages[3].1), None);
    }

    #[test]
    fn large_workspace_cannot_hide_materialized_file_page() {
        let mut img = sample();
        let process_wire = img.encode();
        img.workspace = Some(vec![0xab; 3 << 20]);
        let wire = img.encode();
        // A v4 image changes the magic and appends exactly one framed blob.
        assert_eq!(&wire[8..process_wire.len()], &process_wire[8..]);
        let delta = img.workspace.as_ref().unwrap();
        let tail = &wire[process_wire.len()..];
        assert_eq!(&tail[..8], &(delta.len() as u64).to_le_bytes());
        assert_eq!(&tail[8..], delta);

        let (va, reference) = img.procs[0].pages.pop().unwrap();
        assert!(matches!(reference, PageBody::File { .. }));
        assert!(img.push_page(0, va, &[0x57; PAGE]));
        let expanded = img.encode();
        assert!(expanded.len() >= wire.len() + PAGE);
        assert!(expanded.ends_with(tail));
    }

    /// Page bodies are keyed by the fast, collidable `image_key`: two
    /// distinct pages with equal keys are never aliased: export refuses the
    /// second page (decode rejects duplicate keys, see `decode`).
    #[test]
    fn image_key_collision_never_aliases_pages() {
        let (x, y) = crate::cas::tests::legacy_collision();
        let (mut px, mut py) = ([0u8; PAGE], [0u8; PAGE]);
        px[..64].copy_from_slice(&x);
        py[..64].copy_from_slice(&y);
        assert_ne!(px, py);
        assert_eq!(CasDigest::image_key(&px), CasDigest::image_key(&py));
        let mut img = sample();
        assert!(img.push_page(0, 0x50_0000, &py));
        assert!(!img.push_page(0, 0x50_1000, &px), "collision refused");
        let d = CasDigest::image_key(&py);
        assert_eq!(img.bodies[&d], py.to_vec());
    }

    #[test]
    fn file_pages_reject_bad_index_and_unaligned_offset() {
        let mut img = sample();
        img.procs[0].pages[3].1 = PageBody::File { file: 1, off: 0 };
        assert_eq!(SnapImage::decode(&img.encode()), Err(ImageError::BadPage));
        img.procs[0].pages[3].1 = PageBody::File { file: 0, off: 5 };
        assert_eq!(SnapImage::decode(&img.encode()), Err(ImageError::BadPage));
        let mut img = sample();
        img.files[0].0 = String::from("rel/x");
        assert_eq!(SnapImage::decode(&img.encode()), Err(ImageError::Invalid));
    }

    #[test]
    fn file_offsets_require_representable_exclusive_ends() {
        let mut img = sample();
        let last = u64::MAX & !(PAGE as u64 - 1);
        img.procs[0].pages[3].1 = PageBody::File { file: 0, off: last };
        assert_eq!(SnapImage::decode(&img.encode()), Err(ImageError::BadPage));
        img.procs[0].pages[3].1 = PageBody::File {
            file: 0,
            off: last - PAGE as u64,
        };
        assert!(SnapImage::decode(&img.encode()).is_ok());
        let p = &mut img.procs[0];
        let span = p.vmas[0].end - p.vmas[0].start;
        p.vmas[0].file = Some((String::from("/bin/x"), last - span + PAGE as u64));
        assert_eq!(p.validate_user(0x10000, 1 << 47), Err(ImageError::Invalid));
        p.vmas[0].file = Some((String::from("/bin/x"), last - span));
        assert_eq!(p.validate_user(0x10000, 1 << 47), Ok(()));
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
    fn painter_later_wins_and_coalesces() {
        let mut p = VmaPainter::default();
        p.paint(0x1000, 0x9000, PROT_RW);
        p.paint(0x3000, 0x5000, PROT_RO); // split
        p.paint(0x4000, 0x5000, PROT_RW); // re-merge right half
        p.paint(0x8000, 0xa000, PROT_RX); // overlap tail
        p.paint(0x2000, 0x3000, PROT_RW); // already covered
        assert_eq!(p.prot_at(0x3000), Some(PROT_RO));
        assert_eq!(p.prot_at(0xa000), None);
        let v: Vec<(u64, u64, u64)> = p
            .finish()
            .iter()
            .map(|r| (r.start, r.end, r.flags))
            .collect();
        assert_eq!(
            v,
            [
                (0x1000, 0x3000, PROT_RW),
                (0x3000, 0x4000, PROT_RO),
                (0x4000, 0x8000, PROT_RW),
                (0x8000, 0xa000, PROT_RX)
            ]
        );
    }

    #[test]
    fn user_validation() {
        const MIN: u64 = 0x1_0000;
        const MAX: u64 = 0x7fff_ffff_f000;
        let img = sample();
        for p in &img.procs {
            assert_eq!(p.validate_user(MIN, MAX), Ok(()));
        }
        let bad = |f: &dyn Fn(&mut ProcImage)| {
            let mut p = img.procs[0].clone();
            f(&mut p);
            p.validate_user(MIN, MAX)
        };
        let inv = Err(ImageError::Invalid);
        assert_eq!(bad(&|p| p.vmas[1].end = 0xffff_8000_0000_0000), inv); // kernel half
        assert_eq!(bad(&|p| p.vmas[1].end = MAX + 0x1000), inv);
        assert_eq!(bad(&|p| p.vmas[0].start = 0), inv); // below USER_MIN
        assert_eq!(bad(&|p| p.vmas[0].start = 0x40_0800), inv); // unaligned
        assert_eq!(bad(&|p| p.vmas[0].end = p.vmas[0].start), inv); // empty
        assert_eq!(bad(&|p| p.vmas[1].start = 0x40_1000), inv); // overlap
        assert_eq!(bad(&|p| p.vmas.swap(0, 1)), inv); // unsorted
        assert_eq!(bad(&|p| p.vmas[0].flags = 0x8000_0000_0000_0007), inv); // raw PTE bits
        assert_eq!(bad(&|p| p.vmas[0].flags = PROT_NONE + 1), inv); // unknown code
        assert_eq!(bad(&|p| p.vmas[0].flags = PROT_NONE), Ok(())); // no-access VMA
        assert_eq!(
            bad(&|p| p.vmas[0].file = Some((String::from("rel"), 0))),
            inv
        );
        assert_eq!(
            bad(&|p| p.vmas[0].file = Some((String::from("/x"), 3))),
            inv
        );
        assert_eq!(bad(&|p| p.pages.push((0x9000_0000, PageBody::Zero))), inv); // no VMA
        assert_eq!(
            bad(&|p| p.pages.insert(0, (0x3f_f000, PageBody::Zero))),
            inv
        );
    }

    #[test]
    fn v2_magic_decodes_flagged_and_reencodes_identically() {
        let img = sample();
        let mut b = img.encode();
        assert_eq!(&b[..8], MAGIC);
        b[..8].copy_from_slice(MAGIC_V2);
        let old = SnapImage::decode(&b).expect("v2 decodes");
        assert!(old.v2_regs && !img.v2_regs);
        assert_eq!(old.encode(), b);
        b[7] = 1;
        assert_eq!(SnapImage::decode(&b), Err(ImageError::BadMagic));
    }

    #[test]
    fn workspace_requires_v4_and_is_inside_tenant_seal() {
        use crate::snapshot_seal::{SealKey, open, seal};
        let mut img = sample();
        let legacy_len = img.encode().len();
        img.workspace = Some(vec![1, 2, 3]);
        let mut wire = img.encode();
        assert_eq!(&wire[..8], MAGIC_V4);
        assert_eq!(SnapImage::decode(&wire), Ok(img));
        for n in legacy_len..wire.len() {
            assert!(SnapImage::decode(&wire[..n]).is_err());
        }
        let key = SealKey::from_bytes([9; 32]);
        let mut sealed = seal(&key, 3, &wire);
        sealed[wire.len() - 1] ^= 1;
        assert!(open(&key, 3, &sealed).is_err());
        wire[..8].copy_from_slice(MAGIC);
        assert_eq!(SnapImage::decode(&wire), Err(ImageError::TrailingBytes));
        wire[..8].copy_from_slice(MAGIC_V4);
        wire[legacy_len..legacy_len + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(SnapImage::decode(&wire), Err(ImageError::TooLarge));
    }

    #[test]
    fn section_decoders_preflight_before_first_record() {
        fn check<T>(row: &[u8], decode: impl Fn(&mut Reader<'_>) -> Result<Vec<T>, ImageError>) {
            let mut wire = 1u64.to_le_bytes().to_vec();
            wire.extend_from_slice(row);
            assert_eq!(decode(&mut Reader { b: &wire }).unwrap().len(), 1);
            wire[..8].copy_from_slice(&2u64.to_le_bytes());
            wire.extend_from_slice(&row[..row.len() - 1]);
            let mut r = Reader { b: &wire };
            assert!(matches!(decode(&mut r), Err(ImageError::Truncated)));
            assert_eq!(r.b, &wire[8..]);
        }
        let mut file = [0; 41];
        file[0] = 1;
        file[8] = b'/';
        check(&file, decode_files);
        check(&[0; 8], decode_blobs);
        check(&[0; 25], decode_vmas);
        check(&[0; 9], |r| decode_pages(r, &BTreeMap::new(), 0));
    }

    #[test]
    fn process_count_requires_minimum_wire_budget_before_parsing() {
        let mut header = MAGIC.to_vec();
        for word in [0, 0, 0, MAX_PROCS as u64] {
            put(&mut header, word);
        }
        let mut image = header.clone();
        for i in 0..MAX_PROCS {
            for word in [if i == 0 { u64::MAX } else { 0 }, i as u64, 0, 0, 0] {
                put(&mut image, word);
            }
        }
        assert_eq!(SnapImage::decode(&image).unwrap().procs.len(), MAX_PROCS);
        assert_eq!(
            SnapImage::decode_with_proc_limit(&header, MAX_PROCS - 1),
            Err(ImageError::TooLarge)
        );
        assert_eq!(
            SnapImage::decode_with_proc_limit(&header, MAX_PROCS),
            Err(ImageError::Truncated)
        );
        assert_eq!(
            SnapImage::decode_with_proc_limit(&image, usize::MAX)
                .unwrap()
                .procs
                .len(),
            MAX_PROCS
        );
        // An invalid first parent distinguishes preflight from a later short read.
        image[header.len()..header.len() + 8].fill(0);
        assert_eq!(SnapImage::decode(&image), Err(ImageError::BadTree));
        image.pop();
        assert_eq!(SnapImage::decode(&image), Err(ImageError::Truncated));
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
