//! Writable file-backed `MAP_SHARED` (docs/design/shared-file-mmap.md, v1).
//!
//! One [`ShmObject`] per (namespace, inode) with a live shared mapping: the
//! inode's page cache. Its frames are authoritative while it lives; the VFS
//! payload (`FileData`) is brought up to date ("writeback") before anything
//! reads the payload (`read`, `exec`, snapshots), and `write`/`truncate`
//! push their bytes into the frames ("refresh"). Faults copy a page of the
//! file into a fresh charged frame on first touch; the read-only CAS frames
//! of the file are never mapped writable.
//!
//! The object names its file by fd handle (inode identity), so a rename
//! while mapped writes back to the new name and an unlink while mapped
//! writes into the orphan (freed with the last reference, as on Linux).
//! It holds the inode open (`OpenToken`) for as long as any VMA maps it.
//!
//! Lock order: VFS, then the object's page table. Writeback copies frames
//! out under the page lock and writes the VFS after dropping it.

use super::shm_anon::ShmObject;
use crate::filedata::FileData;
use crate::vfs::{CowVfs, OpenToken};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use hal::mm::SpinLock;

const PAGE: usize = 4096;

/// The file side of a shared file object.
pub(crate) struct FileBack {
    /// Fd handle key of the inode (`vfs::HANDLE_PREFIX`).
    pub(crate) key: String,
    vfs: CowVfs,
    _open: Arc<OpenToken>,
    /// Serializes syscall writebacks from dirty take through VFS publication.
    /// Never acquired by the scheduler or snapshot path.
    writeback: SpinLock<()>,
    /// `writeback_dirty` calls between their take and their copy.
    inflight: AtomicUsize,
    /// Ghost: writebacks of this object (cost tests).
    #[cfg(test)]
    pub(crate) wb: AtomicUsize,
}

/// Live objects by `(CowVfs::ns_id, handle key)`. The object holds a
/// `share()` of its namespace, so an id is never reused while listed.
static REG: SpinLock<BTreeMap<(usize, String), Weak<ShmObject>>> = SpinLock::new(BTreeMap::new());
/// Entries in `REG` (fast path: no shared file mapping anywhere).
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// The live object of file `key` in `vfs`'s namespace, if any.
pub(crate) fn lookup(vfs: &CowVfs, key: &str) -> Option<Arc<ShmObject>> {
    if LIVE.load(Ordering::Relaxed) == 0 || !key.starts_with(crate::vfs::HANDLE_PREFIX) {
        return None;
    }
    REG.lock()
        .get(&(vfs.ns_id(), String::from(key)))
        .and_then(Weak::upgrade)
}

/// The live object of the file at path `raw` (resolved like `read`), if
/// any: a path read writes back only its own file's object, never every
/// shared mapping of the namespace. O(1) when no shared file mapping lives.
pub(crate) fn lookup_path(vfs: &CowVfs, cwd: &str, raw: &str) -> Option<Arc<ShmObject>> {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return None;
    }
    if raw.starts_with(crate::vfs::HANDLE_PREFIX) {
        return lookup(vfs, raw);
    }
    let norm = vfs.resolve_path(cwd, raw, true).ok()?;
    let key = alloc::format!("{}{}", crate::vfs::HANDLE_PREFIX, vfs.ino(&norm));
    lookup(vfs, &key)
}

/// Every live object of `vfs`'s namespace (freeze/snapshot writeback).
pub(crate) fn all_in(vfs: &CowVfs) -> Vec<Arc<ShmObject>> {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return Vec::new();
    }
    let reg = REG.lock();
    ns_entries(&reg, vfs.ns_id())
        .filter_map(|(_, w)| w.upgrade())
        .collect()
}

/// Does `vfs`'s namespace have a live shared file mapping? (stat/fstat
/// fast-path guard: no allocation, and other tenants' mappings neither
/// cost anything nor disable this tenant's fast path.)
pub(crate) fn any_in(vfs: &CowVfs) -> bool {
    if LIVE.load(Ordering::Relaxed) == 0 {
        return false;
    }
    let reg = REG.lock();
    ns_entries(&reg, vfs.ns_id()).any(|(_, w)| w.strong_count() > 0)
}

/// `ns`'s entries only: a key range, O(log n + own entries), never a scan
/// of other tenants' objects (K-a: cost independent of tenant count).
fn ns_entries(
    reg: &BTreeMap<(usize, String), Weak<ShmObject>>,
    ns: usize,
) -> impl Iterator<Item = (&(usize, String), &Weak<ShmObject>)> {
    let r = reg.range((ns, String::new())..);
    r.take_while(move |((n, _), _)| *n == ns).inspect(|_| {
        #[cfg(test)]
        EXAMINED.fetch_add(1, Ordering::Relaxed);
    })
}

#[cfg(test)]
static EXAMINED: AtomicUsize = AtomicUsize::new(0);

/// The object of file `key`, created if none is live. `None` if `key` is
/// not an open regular file handle.
pub(crate) fn get_or_create(vfs: &CowVfs, key: &str) -> Option<Arc<ShmObject>> {
    if !key.starts_with(crate::vfs::HANDLE_PREFIX) {
        return None;
    }
    let mut reg = REG.lock();
    reg.retain(|_, w| w.strong_count() > 0);
    let k = (vfs.ns_id(), String::from(key));
    if let Some(o) = reg.get(&k).and_then(Weak::upgrade) {
        return Some(o);
    }
    let open = vfs.rehold(key)?;
    let obj = Arc::new(ShmObject::new_file(FileBack {
        key: String::from(key),
        vfs: vfs.share(),
        _open: open,
        writeback: SpinLock::new(()),
        inflight: AtomicUsize::new(0),
        #[cfg(test)]
        wb: AtomicUsize::new(0),
    }));
    reg.insert(k, Arc::downgrade(&obj));
    LIVE.store(reg.len(), Ordering::Relaxed);
    Some(obj)
}

/// Pages copied by writebacks so far (cost tests: O(dirty)).
static WB_PAGES: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn wb_pages() -> usize {
    WB_PAGES.load(Ordering::Relaxed)
}

/// O(dirty pages) writeback (K-b3): copy only the pages written since the
/// last writeback, in the `shm_dirty` order. Take the recorded indices
/// under the page lock (a write fault records and maps under it, so it is
/// either wholly before the take or re-records after), unmap them from
/// every mapper (`tasks::shm_zap`; a later store write-faults and
/// re-records), and copy only after every CPU acknowledged the flush. If
/// the zap or a shootdown failed, the pages stay recorded (a still
/// writable mapping's stores are caught by the next writeback) and are
/// copied anyway. The caller must not hold its mm lock.
pub(crate) fn writeback_dirty(cur: &super::ProcessContext, o: &Arc<ShmObject>) {
    let Some(f) = o.file.as_ref() else {
        return;
    };
    #[cfg(test)]
    f.wb.fetch_add(1, Ordering::Relaxed);
    // An exiting mapper may already have taken the dirty pages. An empty
    // set is not evidence of coherence until that caller has published.
    let _publish = f.writeback.lock();
    let taken = {
        let _pages = o.pages();
        f.inflight.fetch_add(1, Ordering::SeqCst);
        o.dirty.lock().take()
    };
    if taken.pages().is_empty() {
        f.inflight.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    let failed0 = hal::tlb::stats().1;
    let mut zapped = true;
    let idx = taken.pages();
    let mut it = idx.iter().copied().peekable();
    while let Some(lo) = it.next() {
        // One zap per run of consecutive indices.
        let mut hi = lo + 1;
        while it.next_if_eq(&hi).is_some() {
            hi += 1;
        }
        zapped &= super::tasks::shm_zap(cur, o, lo, hi);
    }
    let acked = hal::tlb::stats().1 == failed0;
    if !crate::shm_wb_plan::keep_dirty(zapped, acked) {
        let p = taken.protected(crate::shm_dirty::WpAcked::after_acked_flush());
        let copied = o.copy_back(Some(p.pages()));
        o.remark(crate::shm_wb_plan::retry_pages(p.pages(), copied));
    } else {
        o.remark(taken.pages());
        o.copy_back(Some(taken.pages()));
    }
    f.inflight.fetch_sub(1, Ordering::SeqCst);
}

impl ShmObject {
    /// Snapshot/freeze writeback in O(dirty pages), without a process
    /// context: copy the recorded pages and leave them recorded (still
    /// mapped writable, a later store is caught by the next writeback).
    /// While a `writeback_dirty` has taken pages it has not copied yet,
    /// copy every page (`shm_wb_plan::peek_full`, Verus: the snapshot
    /// misses no write).
    #[must_use]
    pub(crate) fn writeback_snapshot(&self) -> bool {
        let Some(f) = self.file.as_ref() else {
            return true;
        };
        let only = {
            let _pages = self.pages();
            let inflight = f.inflight.load(Ordering::SeqCst) != 0;
            if crate::shm_wb_plan::peek_full(inflight) {
                None
            } else {
                Some(self.dirty.lock().indices())
            }
        };
        if only.as_ref().is_some_and(|v| v.is_empty()) {
            return true;
        }
        self.copy_back(only.as_deref())
    }
}

impl ShmObject {
    fn remark(&self, indices: &[u64]) {
        if indices.is_empty() {
            return;
        }
        let pages = self.pages();
        let mut d = self.dirty.lock();
        for i in indices {
            // Truncate may have removed the frame since the take.
            if pages.contains_key(i) {
                d.mark(*i);
            }
        }
    }

    /// Current payload of the backing file.
    pub(crate) fn file_data(&self) -> Option<Arc<FileData>> {
        let f = self.file.as_ref()?;
        f.vfs.read_file("/", &f.key).ok()
    }

    /// Copy the pages `only` (all resident pages if `None`) into the VFS
    /// payload where their bytes differ.
    fn copy_back(&self, only: Option<&[u64]>) -> bool {
        let Some(f) = self.file.as_ref() else {
            return false;
        };
        let snap: Vec<(u64, alloc::boxed::Box<[u8; PAGE]>)> = {
            let pages = self.pages();
            let read = |(i, o): (u64, &hal::mm::ShmOwner)| {
                let mut b = alloc::boxed::Box::new([0u8; PAGE]);
                o.read_page(&mut b);
                (i, b)
            };
            match only {
                None => pages.iter().map(|(&i, o)| read((i, o))).collect(),
                Some(idx) => idx
                    .iter()
                    .filter_map(|i| pages.get(i).map(|o| read((*i, o))))
                    .collect(),
            }
        };
        if snap.is_empty() {
            return true;
        }
        WB_PAGES.fetch_add(snap.len(), Ordering::Relaxed);
        let Ok(data) = f.vfs.read_file("/", &f.key) else {
            return false;
        };
        let mut out: Option<FileData> = None;
        for (i, b) in &snap {
            let cur = data.page(*i as usize);
            if cur.is_empty() || cur == &b[..cur.len()] {
                continue;
            }
            let nd = out.get_or_insert_with(|| FileData::clone(&data));
            if nd.write_at(*i as usize * PAGE, &b[..cur.len()]).is_none() {
                return false;
            }
        }
        if let Some(nd) = out {
            // The file's delta was charged when the writable mapping was
            // made (`materialize`), and the length is unchanged: no quota
            // failure is possible here.
            return f
                .vfs
                .share()
                .write_file_arc("/", &f.key, Arc::new(nd))
                .is_ok();
        }
        true
    }

    /// Copy the payload's bytes of `[lo, hi)` into the frames that hold them
    /// (after `write`/`truncate` changed the payload). Bytes past EOF read
    /// as zero, as on Linux after a shrink.
    pub(crate) fn refresh(&self, lo: usize, hi: usize) {
        let Some(data) = self.file_data() else {
            return;
        };
        let pages = self.pages();
        let first = (lo / PAGE) as u64;
        for (&i, o) in pages.range(first..) {
            let start = i as usize * PAGE;
            if start >= hi {
                break;
            }
            let mut b = [0u8; PAGE];
            let cur = data.page(i as usize);
            b[..cur.len()].copy_from_slice(cur);
            let _ = o.write_page(0, &b);
        }
    }
}

/// Charge a file's full payload to the namespace's delta now, so writeback
/// of a later shared store can never fail on quota (design section 8).
pub(crate) fn materialize(vfs: &CowVfs, key: &str) -> Result<(), crate::vfs::VfsError> {
    let data = vfs.read_file("/", key)?;
    vfs.share().write_file_arc("/", key, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_per_namespace_and_follows_the_inode() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/m", b"abc").unwrap();
        let (key, tok) = v.open_handle("/tmp/m").unwrap();
        assert!(lookup(&v, &key).is_none());
        let o = get_or_create(&v, &key).unwrap();
        assert!(Arc::ptr_eq(&o, &lookup(&v, &key).unwrap()));
        assert!(Arc::ptr_eq(&o, &get_or_create(&v.share(), &key).unwrap()));
        let other = v.fork();
        assert!(lookup(&other, &key).is_none());
        assert_eq!(all_in(&v).len(), 1);
        assert!(any_in(&v) && !any_in(&other));
        // The object keeps the inode open after the fd closes; a rename
        // while mapped still names the same file.
        drop(tok);
        v.rename("/", "/tmp/m", "/tmp/n", false).unwrap();
        assert_eq!(&*o.file_data().unwrap().to_vec(), b"abc");
        assert!(get_or_create(&v, "/tmp/n").is_none());
        drop(o);
        assert!(lookup(&v, &key).is_none());
    }

    /// K-a cost: a namespace's lookup visits only its own entries, however
    /// many shared mappings other tenants hold.
    #[test]
    fn all_in_cost_independent_of_other_tenants() {
        let mut a = CowVfs::new(1 << 20);
        a.write_file("/", "/tmp/m", b"x").unwrap();
        let (ka, _ta) = a.open_handle("/tmp/m").unwrap();
        let _oa = get_or_create(&a, &ka).unwrap();
        let mut held = Vec::new();
        for i in 0..32 {
            let mut b = CowVfs::new(1 << 20);
            let name = alloc::format!("/tmp/b{i}");
            b.write_file("/", &name, b"y").unwrap();
            let (kb, tb) = b.open_handle(&name).unwrap();
            held.push((get_or_create(&b, &kb).unwrap(), tb, b));
        }
        let e0 = EXAMINED.load(Ordering::Relaxed);
        assert_eq!(all_in(&a).len(), 1);
        assert!(any_in(&a));
        // Tests run in parallel and may bump the counter too; a scan of the
        // 32 foreign entries would add >= 32 per call.
        assert!(EXAMINED.load(Ordering::Relaxed) - e0 < 32);
    }

    /// K-a cost: reading a file by path writes back that file's shared
    /// object only, not every shared mapping of the namespace.
    #[test]
    fn lookup_path_names_only_its_own_object() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/m", b"m").unwrap();
        v.write_file("/", "/tmp/n", b"n").unwrap();
        let (km, _tm) = v.open_handle("/tmp/m").unwrap();
        let (kn, _tn) = v.open_handle("/tmp/n").unwrap();
        let om = get_or_create(&v, &km).unwrap();
        let on = get_or_create(&v, &kn).unwrap();
        assert!(Arc::ptr_eq(&lookup_path(&v, "/tmp", "m").unwrap(), &om));
        assert!(Arc::ptr_eq(&lookup_path(&v, "/", &kn).unwrap(), &on));
        assert!(lookup_path(&v, "/", "/tmp/none").is_none());
        v.rename("/", "/tmp/n", "/tmp/r", false).unwrap();
        assert!(Arc::ptr_eq(&lookup_path(&v, "/", "/tmp/r").unwrap(), &on));
        v.symlink(b"/tmp/r", "/", "/tmp/s").unwrap();
        assert!(Arc::ptr_eq(&lookup_path(&v, "/", "/tmp/s").unwrap(), &on));
        let p = super::super::ProcessContext::new(9, v.share());
        let wb = |o: &Arc<ShmObject>| o.file.as_ref().unwrap().wb.load(Ordering::Relaxed);
        let (m0, n0) = (wb(&om), wb(&on));
        assert_eq!(&*p.file_data("/", "/tmp/m").unwrap().to_vec(), b"m");
        assert_eq!((wb(&om) - m0, wb(&on) - n0), (1, 0));
    }

    #[test]
    fn read_waits_for_peer_writeback_publication() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/m", b"old").unwrap();
        let (key, _tok) = v.open_handle("/tmp/m").unwrap();
        let obj = get_or_create(&v, &key).unwrap();
        let file = obj.file.as_ref().unwrap();
        // Pause a peer after its dirty take, before publishing to the VFS.
        let publishing = file.writeback.lock();
        let view = v.share();
        std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let proc = super::super::ProcessContext::new(9, view);
                proc.file_data("/", "/tmp/m").unwrap().to_vec()
            });
            while file.wb.load(Ordering::Relaxed) == 0 {
                std::thread::yield_now();
            }
            v.write_file("/", &key, b"new").unwrap();
            drop(publishing);
            assert_eq!(reader.join().unwrap().as_slice(), b"new");
        });
    }

    #[test]
    fn materialize_charges_the_payload_once() {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/", "/tmp/m", &[1u8; 5000]).unwrap();
        let (key, _t) = v.open_handle("/tmp/m").unwrap();
        let before = v.usage().bytes;
        materialize(&v, &key).unwrap();
        assert_eq!(v.usage().bytes, before);
        let tiny = CowVfs::new(16);
        assert!(materialize(&tiny, "/\0i/1").is_err());
    }
}
