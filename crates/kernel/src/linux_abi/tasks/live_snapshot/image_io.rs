//! Snapshot EXPORT / IMPORT (ARCHITECTURE §5.4, phase 3b): a frozen
//! single-threaded process becomes a sealed byte image (`snapshot_image`
//! container, `snapshot_seal` HMAC under a per-boot kernel key bound to the
//! tenant), and an image becomes a new frozen snapshot thawable with THAW.
//!
//! IMPORT treats the image as hostile even after the MAC verifies: every
//! field is re-validated as if a tenant had written it (registers and XSAVE
//! image, signal handlers, cursors, VMAs, pages) and the memory it maps is
//! checked against the importer's limits before anything is allocated.
//! Register state never carries CS/SS (the kernel always returns through
//! its fixed Ring 3 selectors). File-backed and non-resident file pages are
//! materialized into the image, so it names no host paths; the imported
//! process gets the importer's own FD table (objects inside the tenant).

use super::*;
use crate::snapshot_image::{
    PROT_RO, PROT_RW, PROT_RX, PageBody, ProcImage, SnapImage, VmaPainter,
};
use crate::snapshot_seal::{self, SealError};
use hal::privilege;
use hal::syscall::FxState;

/// Per-boot sealing key and tenant id. Kernel memory only: never mapped into
/// a user address space, never written to any VFS.
static SEAL: SpinLock<Option<([u8; 32], u64)>> = SpinLock::new(None);

fn seal_key() -> ([u8; 32], u64) {
    let mut g = SEAL.lock();
    *g.get_or_insert_with(|| {
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&hal::rng::hardware_entropy_u64().to_le_bytes());
        }
        // One session per boot is one tenant until the control plane assigns
        // tenant ids; an image never verifies under another tenant or boot.
        (k, hal::rng::hardware_entropy_u64())
    })
}

/// Largest image IMPORT accepts (bytes).
pub(in crate::linux_abi) const MAX_IMAGE: usize = 256 << 20;

/// Linux `RLIMIT_AS`.
const RLIMIT_AS: usize = 9;
const REG_WORDS: usize = 20;
const STATE_WORDS: usize = 6;

fn prot_of(f: PageFlags) -> u64 {
    if f.0 & paging::FLAG_WRITABLE != 0 {
        PROT_RW
    } else if f.0 & paging::FLAG_NO_EXECUTE == 0 {
        PROT_RX
    } else {
        PROT_RO
    }
}

fn flags_of(prot: u64) -> PageFlags {
    match prot {
        PROT_RW => PageFlags::USER_RW,
        PROT_RX => PageFlags::USER_RX,
        _ => PageFlags::USER_RO,
    }
}

fn words(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn word(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8 bytes"))
}

fn regs_blob(r: &UserRegs) -> Vec<u8> {
    let mut b = words(&[
        r.r15,
        r.r14,
        r.r13,
        r.r12,
        r.rbp,
        r.rbx,
        r.r11,
        r.rcx,
        r.r9,
        r.r8,
        r.r10,
        r.rdx,
        r.rsi,
        r.rdi,
        r.rax,
        r.rsp,
        r.fs_base,
        r.user_rcx,
        r.user_r11,
        r.iret as u64,
    ]);
    let (fx, n) = r.fx_state.to_sigframe();
    b.extend_from_slice(&fx[..n]);
    b
}

/// Registers from an untrusted blob: user RIP/RSP/FS.base, sanitized RFLAGS,
/// an XSAVE image XRSTOR cannot fault on (`FxState::from_sigframe`).
fn regs_from_blob(b: &[u8]) -> Option<UserRegs> {
    if b.len() != REG_WORDS * 8 + FxState::sigframe_size() {
        return None;
    }
    let w = |i| word(b, i);
    let iret = match w(19) {
        0 => false,
        1 => true,
        _ => return None,
    };
    let (rip, rsp, fs) = (w(7), w(15), w(16));
    if !privilege::is_user_return_rip(rip)
        || !privilege::is_user_return_rsp(rsp)
        || !privilege::is_user_fs_base(fs)
    {
        return None;
    }
    Some(UserRegs {
        r15: w(0),
        r14: w(1),
        r13: w(2),
        r12: w(3),
        rbp: w(4),
        rbx: w(5),
        r11: privilege::sanitize_user_rflags(w(6)),
        rcx: rip,
        r9: w(8),
        r8: w(9),
        r10: w(10),
        rdx: w(11),
        rsi: w(12),
        rdi: w(13),
        rax: w(14),
        rsp,
        fs_base: fs,
        user_rcx: w(17),
        user_r11: w(18),
        iret,
        fx_state: FxState::from_sigframe(&b[REG_WORDS * 8..])?,
    })
}

fn state_blob(p: &ProcessContext) -> Vec<u8> {
    let mut v = alloc::vec![
        p.brk_cur,
        p.mmap_next,
        p.mono_lag,
        p.sig_blocked,
        p.active_clear_tid,
        p.sigact.len() as u64,
    ];
    for a in p.sigact.iter() {
        v.extend_from_slice(&[a.handler, a.flags, a.restorer, a.mask]);
    }
    words(&v)
}

/// Apply an untrusted state blob to `p`: user-range cursors, handlers that
/// are SIG_DFL/SIG_IGN or user code, a MONOTONIC lag no larger than the
/// frozen clock.
fn apply_state(p: &mut ProcessContext, b: &[u8], mono_ns: u64) -> Option<()> {
    if b.len() < STATE_WORDS * 8 || b.len() % 8 != 0 {
        return None;
    }
    let w = |i| word(b, i);
    let n = w(5) as usize;
    if n != p.sigact.len() || b.len() != (STATE_WORDS + 4 * n) * 8 {
        return None;
    }
    let user = |a: u64| a <= hal::uaccess::USER_MAX;
    let code = |a: u64| a == 0 || privilege::is_user_return_rip(a);
    if !user(w(0)) || !user(w(1)) || w(2) > mono_ns || !code(w(4)) {
        return None;
    }
    let mut acts = p.sigact.clone();
    for (i, a) in acts.iter_mut().enumerate() {
        let o = STATE_WORDS + 4 * i;
        let (h, r) = (w(o), w(o + 2));
        if !(h <= 1 || privilege::is_user_return_rip(h)) || !code(r) {
            return None;
        }
        *a = crate::signal::SigAction {
            handler: h,
            flags: w(o + 1),
            restorer: r,
            mask: w(o + 3),
        };
    }
    p.brk_cur = w(0);
    p.mmap_next = w(1);
    p.mono_lag = w(2);
    p.sig_blocked = w(3) & !((1 << (9 - 1)) | (1 << (19 - 1))); // never SIGKILL/SIGSTOP
    p.active_clear_tid = w(4);
    p.sigact = acts;
    Some(())
}

/// Most sibling threads one imported process may carry.
const MAX_IMAGE_THREADS: usize = 256;
const THREAD_WORDS: usize = 9;
const NO_DEADLINE: u64 = u64::MAX;

fn thread_rec_len() -> usize {
    THREAD_WORDS * 8 + REG_WORDS * 8 + FxState::sigframe_size()
}

/// Sibling threads (runnable, then parked in `FUTEX_WAIT`). Deadlines are
/// stored relative to the frozen clock so they survive a clock change.
fn threads_blob(p: &ProcessContext, frozen: u64) -> Vec<u8> {
    let rel = |d: Option<u64>| d.map_or(NO_DEADLINE, |t| t.saturating_sub(frozen));
    let mut b = words(&[p.active_tid]);
    let all = p
        .runnable
        .iter()
        .map(|t| (0, 0, None, t))
        .chain(p.futex_parked.iter().map(|(a, d, t)| (1, *a, *d, t)));
    for (kind, uaddr, park, t) in all {
        b.extend(words(&[
            t.tid,
            kind,
            uaddr,
            rel(park),
            rel(t.wait_deadline),
            t.sig_blocked,
            t.sig_pending,
            t.child_tidptr,
            t.flags,
        ]));
        b.extend(regs_blob(&t.regs));
    }
    b
}

/// Apply an untrusted thread blob: distinct user-range tids other than the
/// main one, user registers, aligned user futex words, user clear-tid
/// pointers, SIGKILL/SIGSTOP never blocked.
fn apply_threads(p: &mut ProcessContext, b: &[u8], mono_ns: u64) -> Option<()> {
    let n = thread_rec_len();
    if b.len() < 8 || (b.len() - 8) % n != 0 || (b.len() - 8) / n > MAX_IMAGE_THREADS {
        return None;
    }
    // The thread that froze (whose registers are the snapshot's).
    let active = word(b, 0);
    if active == 0 || active > i32::MAX as u64 {
        return None;
    }
    let abs = |r: u64| (r != NO_DEADLINE).then(|| mono_ns.saturating_add(r));
    let user = |a: u64| a <= hal::uaccess::USER_MAX;
    let mut table = crate::thread::ThreadTable::new(p.vpid as u64);
    if active != p.vpid as u64 {
        table.spawn_thread_as(active, 0, 0);
    }
    p.runnable.clear();
    p.futex_parked.clear();
    for rec in b[8..].chunks(n) {
        let w = |i| word(rec, i);
        let tid = w(0);
        if tid == 0 || tid > i32::MAX as u64 || table.threads.contains_key(&tid) {
            return None;
        }
        let (kind, uaddr) = (w(1), w(2));
        if !user(w(7)) || w(8) > u32::MAX as u64 {
            return None;
        }
        let regs = regs_from_blob(&rec[THREAD_WORDS * 8..])?;
        let t = SavedThread {
            tid,
            wait_deadline: abs(w(4)),
            sig_blocked: w(5) & !((1 << (9 - 1)) | (1 << (19 - 1))),
            sig_pending: w(6),
            regs,
            child_tidptr: w(7),
            flags: w(8),
        };
        table.spawn_thread_as(tid, regs.rsp, regs.fs_base);
        match kind {
            0 if uaddr == 0 && w(3) == NO_DEADLINE => p.runnable.push_back(t),
            1 if uaddr % 4 == 0 && uaddr != 0 && user(uaddr) => {
                p.futex_parked.push((uaddr, abs(w(3)), t))
            }
            _ => return None,
        }
    }
    p.threads = table;
    p.active_tid = active;
    Some(())
}

fn in_vdso(va: u64) -> bool {
    (crate::vdso::VVAR_ADDR..crate::vdso::VDSO_ADDR + PAGE_SIZE).contains(&va)
}

/// Serialize snapshot `id` (owned by `caller`) into a sealed image.
pub(in crate::linux_abi) fn export(id: u64, caller: i64) -> Result<Vec<u8>, i64> {
    let snaps = SNAPSHOTS.lock();
    let snap = snaps.get(&id).ok_or(-ENOENT)?;
    if snap.owner != caller {
        return Err(-EPERM);
    }
    let p = &snap.proc;
    // One process (threads included); trees are 3c.
    if !snap.members.is_empty() || !snap.zombies.is_empty() {
        return Err(-EINVAL);
    }
    let mut img = SnapImage {
        mono_ns: snap.frozen_mono_ns,
        ..Default::default()
    };
    img.procs.push(ProcImage {
        parent: None,
        vpid: p.vpid,
        blobs: alloc::vec![
            regs_blob(&snap.regs),
            state_blob(p),
            threads_blob(p, snap.frozen_mono_ns),
        ],
        vmas: Vec::new(),
        pages: Vec::new(),
    });
    // Kernel VMAs (newer win), then each resident page's real protection.
    let mut paint = VmaPainter::default();
    for v in &p.vmas {
        paint.paint(v.start, v.end, prot_of(v.flags));
    }
    let active = paging::active_pml4();
    paging::switch_pml4(snap.pml4);
    let mut resident: Vec<(u64, PageFlags)> = Vec::new();
    let walked = paging::for_each_user_page(&mut |va, f| {
        if !in_vdso(va) {
            resident.push((va, f));
        }
    });
    let mut buf = [0u8; crate::snapshot_image::PAGE];
    let mut result = walked.map_err(|_| -EINVAL);
    let mut pages: BTreeMap<u64, [u8; crate::snapshot_image::PAGE]> = BTreeMap::new();
    if result.is_ok() {
        for &(va, f) in &resident {
            paint.paint(va, va + PAGE_SIZE, prot_of(f));
            if let Err(e) = uaccess::copy_from_user(va, &mut buf) {
                result = Err(e);
                break;
            }
            pages.insert(va, buf);
        }
    }
    paging::switch_pml4(active);
    result?;
    // Non-resident pages of file mappings are materialized from the file.
    for v in &p.vmas {
        let Some(data) = v.file_data.as_ref() else {
            continue;
        };
        let mut va = v.start;
        while va < v.end {
            if !pages.contains_key(&va) && !in_vdso(va) {
                if pages.len() >= crate::snapshot_image::MAX_PAGES {
                    return Err(-ENOMEM);
                }
                buf.fill(0);
                data.read_at((v.file_off + (va - v.start)) as usize, &mut buf);
                pages.insert(va, buf);
            }
            va += PAGE_SIZE;
        }
    }
    if pages.len() > crate::snapshot_image::MAX_PAGES {
        return Err(-ENOMEM);
    }
    img.procs[0].vmas = paint.finish();
    for (va, data) in &pages {
        img.push_page(0, *va, data);
    }
    drop(snaps);
    let (key, tenant) = seal_key();
    Ok(snapshot_seal::seal(&key, tenant, &img.encode()))
}

/// Create a frozen snapshot owned by the caller from a sealed image.
pub(in crate::linux_abi) fn import(sealed: &[u8]) -> SyscallAction {
    SyscallAction::Return(match import_inner(sealed) {
        Ok(id) => id as i64,
        Err(e) => e,
    })
}

fn import_inner(sealed: &[u8]) -> Result<u64, i64> {
    let (key, tenant) = seal_key();
    let body = snapshot_seal::open(&key, tenant, sealed).map_err(|e| match e {
        SealError::WrongTenant => -EPERM,
        _ => -EINVAL,
    })?;
    let img = SnapImage::decode(body).map_err(|_| -EINVAL)?;
    let [pi] = img.procs.as_slice() else {
        return Err(-EINVAL);
    };
    if pi.parent.is_some() || pi.vpid <= 0 || pi.vpid > i32::MAX as i64 || pi.blobs.len() != 3 {
        return Err(-EINVAL);
    }
    pi.validate_user(hal::uaccess::USER_MIN, hal::uaccess::USER_MAX)
        .map_err(|_| -EINVAL)?;
    if pi
        .vmas
        .iter()
        .any(|v| v.start < crate::vdso::VDSO_ADDR + PAGE_SIZE && v.end > crate::vdso::VVAR_ADDR)
    {
        return Err(-EINVAL);
    }
    let regs = regs_from_blob(&pi.blobs[0]).ok_or(-EINVAL)?;
    let now = now_ns();
    let mono_ns = img.mono_ns.min(now);

    let mut g = CURRENT_PROC.lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut().ok_or(-ENOSYS)?;
    ensure_session(cur, &mut s);
    drop(s);
    // Quotas: the importer's address-space limit and the free frames.
    let mapped: u64 = pi.vmas.iter().map(|v| v.end - v.start).sum();
    if mapped > cur.rlimits[RLIMIT_AS].0 {
        return Err(-ENOMEM);
    }
    let (used, total) = mm::frame_stats();
    let need = pi.pages.len() as u64 + pi.pages.len() as u64 / 256 + 8;
    if need > total.saturating_sub(used) / 2 {
        return Err(-ENOMEM);
    }
    let mut tmpl = capture(cur, 0);
    apply_state(&mut tmpl, &pi.blobs[1], mono_ns).ok_or(-EINVAL)?;
    tmpl.vpid = pi.vpid;
    apply_threads(&mut tmpl, &pi.blobs[2], mono_ns).ok_or(-EINVAL)?;
    tmpl.vmas = pi
        .vmas
        .iter()
        .map(|v| Vma {
            start: v.start,
            end: v.end,
            flags: flags_of(v.flags),
            file_data: None,
            file_off: 0,
        })
        .collect();
    let mut snaps = SNAPSHOTS.lock();
    if snaps.len() >= MAX_SNAPSHOTS {
        return Err(-ENOSPC);
    }
    let pml4 = paging::create_user_pml4().ok_or(-ENOMEM)?;
    let active = paging::active_pml4();
    paging::switch_pml4(pml4);
    let mut built: Result<(), i64> = Ok(());
    let mut vi = 0;
    for (va, body) in &pi.pages {
        while pi.vmas[vi].end <= *va {
            vi += 1; // validate_user: every page lies in a VMA, in order
        }
        let Some(frame) = mm::alloc_frame() else {
            built = Err(-ENOMEM);
            break;
        };
        match img.body(body) {
            Some(data) => {
                let _ = mm::write_frame(&frame, 0, data);
            }
            None => mm::zero_frame(&frame),
        }
        if matches!(body, PageBody::Data(_)) {
            crate::stats::add(crate::stats::Ctr::CopyBytes, PAGE_SIZE);
        }
        if paging::map_4k(*va, frame, flags_of(pi.vmas[vi].flags)).is_err() {
            built = Err(-ENOMEM);
            break;
        }
    }
    if built.is_ok() {
        let _ = crate::vdso::map_current(false);
    }
    paging::switch_pml4(active);
    if let Err(e) = built {
        let _ = paging::destroy_user_pml4(pml4);
        return Err(e);
    }
    cur.flush_wbuf();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    snaps.insert(
        id,
        LiveSnapshot {
            proc: tmpl,
            regs,
            pml4,
            vfs: cur.vfs.snapshot(),
            frozen_mono_ns: mono_ns,
            owner: cur.pid,
            members: Vec::new(),
            zombies: Vec::new(),
        },
    );
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn regs() -> UserRegs {
        UserRegs {
            rcx: 0x40_1000,
            rsp: 0x7fff_0000,
            r11: 0x202,
            fs_base: 0x50_0000,
            ..Default::default()
        }
    }

    #[test]
    fn regs_roundtrip_and_reject_kernel_addresses() {
        let b = regs_blob(&regs());
        let r = regs_from_blob(&b).expect("valid");
        assert_eq!(
            (r.rcx, r.rsp, r.fs_base),
            (0x40_1000, 0x7fff_0000, 0x50_0000)
        );
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            regs_from_blob(&b)
        };
        assert!(set(7, 0xffff_8000_0000_0000).is_none()); // kernel RIP
        assert!(set(7, 0x0000_8000_0000_0000).is_none()); // noncanonical RIP
        assert!(set(15, 0xffff_ffff_ffff_f000).is_none()); // kernel RSP
        assert!(set(16, 0xffff_8000_0000_0000).is_none()); // kernel FS.base
        assert!(set(19, 2).is_none()); // iret flag
        // IOPL 3, NT, VM, IF clear: sanitized, never trusted.
        let r = set(6, 0x3000 | 0x4000 | 0x2_0000).unwrap();
        assert_eq!(
            r.r11,
            privilege::sanitize_user_rflags(0x3000 | 0x4000 | 0x2_0000)
        );
        assert_eq!(r.r11 & 0x3000, 0);
        assert!(regs_from_blob(&b[..b.len() - 1]).is_none());
        // MXCSR reserved bits would #GP in XRSTOR.
        let mut m = b.clone();
        m[REG_WORDS * 8 + 24..REG_WORDS * 8 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(regs_from_blob(&m).is_none());
    }

    #[test]
    fn state_rejects_kernel_handlers_and_future_clock() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        p.sigact[10].handler = 0x40_2000;
        p.mono_lag = 5;
        let b = state_blob(&p);
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        assert!(apply_state(&mut q, &b, 10).is_some());
        assert_eq!(q.sigact[10].handler, 0x40_2000);
        assert!(apply_state(&mut q, &b, 4).is_none()); // lag beyond frozen clock
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            let mut q = ProcessContext::new(8, CowVfs::new(0));
            apply_state(&mut q, &b, 10)
        };
        let h10 = STATE_WORDS + 4 * 10;
        assert!(set(h10, 0xffff_8000_0000_1000).is_none()); // kernel handler
        assert!(set(h10 + 2, 0xffff_8000_0000_1000).is_none()); // kernel restorer
        assert!(set(0, u64::MAX).is_none()); // brk
        assert!(set(5, 65).is_none()); // sigaction count
    }

    #[test]
    fn threads_roundtrip_and_reject_forgeries() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        p.vpid = 7;
        p.active_tid = 9;
        let sib = |tid| SavedThread {
            tid,
            wait_deadline: Some(1_500),
            sig_blocked: u64::MAX,
            sig_pending: 0,
            regs: regs(),
            child_tidptr: 0x60_0000,
            flags: 0x0020_0000,
        };
        p.runnable.push_back(sib(11));
        p.futex_parked.push((0x60_1000, Some(2_000), sib(12)));
        let b = threads_blob(&p, 1_000);
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        q.vpid = 7;
        apply_threads(&mut q, &b, 50_000).expect("valid");
        assert_eq!(q.active_tid, 9);
        assert_eq!(q.runnable[0].tid, 11);
        assert_eq!(q.runnable[0].wait_deadline, Some(50_500)); // rebased
        assert_eq!(q.runnable[0].sig_blocked & (1 << 8), 0); // SIGKILL
        assert_eq!(q.futex_parked[0].0, 0x60_1000);
        assert_eq!(q.futex_parked[0].1, Some(51_000));
        assert!(q.threads.threads.contains_key(&12));
        let rec = 8 + thread_rec_len();
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i..i + 8].copy_from_slice(&v.to_le_bytes());
            let mut q = ProcessContext::new(8, CowVfs::new(0));
            q.vpid = 7;
            apply_threads(&mut q, &b, 50_000)
        };
        assert!(set(rec, 11).is_none()); // duplicate tid
        assert!(set(8, 7).is_none()); // tid of the main thread
        assert!(set(rec + 16, 0xffff_8000_0000_0000).is_none()); // kernel futex
        assert!(set(rec + 16, 0x60_1001).is_none()); // misaligned futex
        assert!(set(8 + 7 * 8, 0xffff_8000_0000_0000).is_none()); // clear_tid
        assert!(set(8 + 8, 2).is_none()); // kind
        assert!(set(8 + (THREAD_WORDS + 7) * 8, 0xffff_8000_0000_0000).is_none()); // RIP
        assert!(set(0, 0).is_none()); // active tid
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        assert!(apply_threads(&mut q, &b[..b.len() - 1], 0).is_none());
    }
}
