//! Snapshot EXPORT / IMPORT (ARCHITECTURE §5.4, phases 3b-3c): a frozen
//! process tree (threads, FD tables, shared pipes/eventfds, zombies) becomes a sealed byte image (`snapshot_image`
//! container, `snapshot_seal` HMAC under a per-boot kernel key bound to the
//! tenant), and an image becomes a new frozen snapshot thawable with THAW.
//!
//! IMPORT treats the image as hostile even after the MAC verifies: every
//! field is re-validated as if a tenant had written it (registers and XSAVE
//! image, signal handlers, cursors, VMAs, pages) and the memory it maps is
//! checked against the importer's limits before anything is allocated.
//! Register state never carries CS/SS (the kernel always returns through
//! its fixed Ring 3 selectors). Pages of file mappings (zero-copy ELF
//! segments, `mmap`ed files) whose bytes still equal the file are recorded as
//! (tenant VFS path, offset) plus the whole file's content digest instead of
//! being copied; IMPORT rebuilds them from the private restored VFS and refuses the
//! image (`EINVAL`) if any named file is missing or its contents changed.
//! Modified pages are copied like anonymous memory. The imported process
//! gets its frozen FD table, with file handles resolved in that same private VFS.

use super::*;
use crate::snapshot_image::{
    PageBody, ProcImage, SnapImage, VmaPainter, PROT_NONE, PROT_RO, PROT_RW, PROT_RX,
};
use crate::snapshot_seal::{self, SealError, SealKey};
use hal::privilege;
use hal::syscall::FxState;

/// Domain-separated derivation root, never the raw firmware key. Without a
/// provisioned host key, portable images verify only within this boot.
static SEAL: SpinLock<Option<SealKey>> = SpinLock::new(None);

fn seal_key(principal: core::num::NonZeroU64) -> Result<(SealKey, u64), i64> {
    let mut g = SEAL.lock();
    if g.is_none() {
        *g = Some(match hal::boot::host_key::take() {
            Some(mut host) => SealKey::from_host(&mut host),
            None => SealKey::try_from_entropy(hal::rng::try_hardware_entropy_u64).ok_or(-EAGAIN)?,
        });
    }
    let root = g.as_ref().ok_or(-EAGAIN)?;
    Ok((root.tenant(principal.get()), principal.get()))
}

fn current_principal() -> Result<core::num::NonZeroU64, i64> {
    cur_proc()
        .lock()
        .as_ref()
        .and_then(|p| p.snapshot_principal)
        .ok_or(-EPERM)
}

/// Largest image IMPORT accepts (bytes).
pub(in crate::linux_abi) const MAX_IMAGE: usize = 256 << 20;

/// Linux `RLIMIT_AS`.
const RLIMIT_AS: usize = 9;
/// Register blob words (v3: + GS.base at word 20). v2 images have 20.
const REG_WORDS: usize = 21;
const REG_WORDS_V2: usize = 20;

const fn reg_words(v2: bool) -> usize {
    if v2 {
        REG_WORDS_V2
    } else {
        REG_WORDS
    }
}
const STATE_WORDS: usize = ip::STATE_WORDS;

fn prot_of(f: PageFlags) -> u64 {
    // PROT_NONE (no present bit) round-trips as PROT_NONE, never as RX.
    if f.0 & paging::FLAG_PRESENT == 0 {
        PROT_NONE
    } else if f.0 & paging::FLAG_WRITABLE != 0 {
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
        PROT_NONE => PageFlags(0),
        _ => PageFlags::USER_RO,
    }
}

/// Leaf flags for a captured page. Pages of a PROT_NONE VMA (present before
/// mprotect(PROT_NONE)) restore as non-present `USER_NONE` leaves that keep
/// their data, exactly like the live kernel.
fn leaf_flags_of(prot: u64) -> PageFlags {
    match prot {
        PROT_NONE => PageFlags::USER_NONE,
        p => flags_of(p),
    }
}

use crate::image_parse as ip;
const _: () = assert!(ip::PG == crate::snapshot_image::PAGE);
const _: () = assert!(ip::PROT_NONE == PROT_NONE);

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
        r.gs_base,
    ]);
    let (fx, n) = r.fx_state.to_sigframe();
    b.extend_from_slice(&fx[..n]);
    b
}

/// Registers from an untrusted blob: user RIP/RSP/FS.base/GS.base, sanitized
/// RFLAGS, an XSAVE image XRSTOR cannot fault on (`FxState::from_sigframe`).
/// `v2`: a pre-GS image (GS.base restores as 0).
fn regs_from_blob(b: &[u8], v2: bool) -> Option<UserRegs> {
    let nw = reg_words(v2);
    if b.len() != nw * 8 + FxState::sigframe_size() {
        return None;
    }
    let w = |i| word(b, i);
    let gs = if v2 { 0 } else { w(20) };
    if !privilege::is_user_fs_base(gs) {
        return None;
    }
    let iret = ip::flag_word(w(19))?;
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
        gs_base: gs,
        user_rcx: w(17),
        user_r11: w(18),
        iret,
        fx_state: FxState::from_sigframe(&b[nw * 8..])?,
    })
}

/// `frozen`: the kernel MONOTONIC at freeze. The image records the process's
/// own MONOTONIC view (`frozen - lag`), which is boot-independent.
fn state_blob(p: &ProcessContext, frozen: u64) -> Vec<u8> {
    let (brk, next) = {
        let mm = p.mm();
        (mm.brk_cur, mm.mmap_next)
    };
    let mut v = alloc::vec![
        brk,
        next,
        frozen.wrapping_sub(p.mono_lag),
        p.sig_blocked,
        p.active_clear_tid,
        p.sigact.len() as u64,
    ];
    for a in p.sigact.iter() {
        v.extend_from_slice(&[a.handler, a.flags, a.restorer, a.mask]);
    }
    // Tail: process group, then the source's suspend-inclusive BOOTTIME at
    // freeze, so an import never moves BOOTTIME below it. Legacy readers
    // took 0 (own group) or 1 (pgid) tail words.
    v.push(p.task.pgid as u64);
    v.push(crate::clock_resync::guest_boot(frozen, p.boot_lag));
    words(&v)
}

/// Apply an untrusted state blob to `p`: user-range cursors, handlers that
/// are SIG_DFL/SIG_IGN or user code. The process's MONOTONIC continues from
/// its frozen view at `mono_ns` (the import time), even on a younger boot
/// whose clock is behind it: the lag then wraps (a lead; every user of
/// `mono_lag` is wrapping arithmetic).
fn apply_state(p: &mut ProcessContext, b: &[u8], mono_ns: u64) -> Option<()> {
    let h = state_check(b, p.sigact.len())?;
    let w = |i| word(b, i);
    let mut acts = p.sigact.clone();
    for (i, a) in acts.iter_mut().enumerate() {
        let o = STATE_WORDS + 4 * i;
        *a = crate::signal::SigAction {
            handler: w(o),
            flags: w(o + 1),
            restorer: w(o + 2),
            mask: w(o + 3),
        };
    }
    {
        let mut mm = p.mm();
        mm.brk_cur = w(0);
        mm.mmap_next = w(1);
    }
    p.mono_lag = crate::clock::import_mono_lag(mono_ns, w(2));
    p.boot_lag = crate::clock_resync::import_boot_lag(mono_ns, w(2), h.src_boot);
    p.sig_blocked = w(3) & !((1 << (9 - 1)) | (1 << (19 - 1))); // never SIGKILL/SIGSTOP
    p.active_clear_tid = w(4);
    p.task.pgid = h.pgid.unwrap_or(p.vpid);
    p.sigact = acts;
    Some(())
}

/// What `state_check` accepted beyond the raw words: the tail's process
/// group (`None`: legacy, own group) and source BOOTTIME.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StateHdr {
    pgid: Option<i64>,
    src_boot: Option<u64>,
}

/// Total validation of an untrusted state blob for `nact` signal actions
/// (Kani `prove_state_check_total`): `Some` means every word `apply_state`
/// reads (`< STATE_WORDS + 4 * nact`) is in bounds, the cursors are user
/// addresses, handlers/restorers are SIG_DFL/SIG_IGN or user code, and the
/// tail is a positive i32 group and a non-negative BOOTTIME.
fn state_check(b: &[u8], nact: usize) -> Option<StateHdr> {
    if b.len() < STATE_WORDS * 8 || b.len() % 8 != 0 {
        return None;
    }
    let w = |i| word(b, i);
    // Verus `image_parse::state_layout_ok`: every word read below is inside.
    if nact > ip::MAX_SIGACTS {
        return None;
    }
    // Tail words after the sigactions: none (legacy), pgid, or pgid + BOOTTIME.
    let tail = if ip::state_layout_ok(b.len(), nact, w(5)) {
        0
    } else if ip::state_layout_ok(b.len() - 8, nact, w(5)) {
        1
    } else if b.len() >= 16 && ip::state_layout_ok(b.len() - 16, nact, w(5)) {
        2
    } else {
        return None;
    };
    let pgid = if tail == 0 {
        None
    } else {
        let group = w(b.len() / 8 - tail);
        if !(1..=i32::MAX as u64).contains(&group) {
            return None;
        }
        Some(group as i64)
    };
    let src_boot = (tail == 2).then(|| w(b.len() / 8 - 1));
    if src_boot.is_some_and(|t| t > i64::MAX as u64) {
        return None;
    }
    let user = |a: u64| a <= hal::uaccess::USER_MAX;
    let code = |a: u64| a == 0 || privilege::is_user_return_rip(a);
    if !user(w(0)) || !user(w(1)) || w(2) > i64::MAX as u64 || !code(w(4)) {
        return None;
    }
    for i in 0..nact {
        let o = STATE_WORDS + 4 * i;
        let (h, r) = (w(o), w(o + 2));
        if !(h <= 1 || privilege::is_user_return_rip(h)) || !code(r) {
            return None;
        }
    }
    Some(StateHdr { pgid, src_boot })
}

const THREAD_WORDS: usize = 9;
const NO_DEADLINE: u64 = u64::MAX;

fn thread_rec_len(v2: bool) -> usize {
    THREAD_WORDS * 8 + reg_words(v2) * 8 + FxState::sigframe_size()
}

fn encode_wait(d: Option<u64>, frozen: u64) -> Result<u64, i64> {
    match d {
        None => Ok(NO_DEADLINE),
        Some(t) => {
            let remaining = t.saturating_sub(frozen);
            (remaining != NO_DEADLINE)
                .then_some(remaining)
                .ok_or(-EOVERFLOW)
        }
    }
}

fn decode_wait(r: u64, now: u64) -> Option<u64> {
    (r != NO_DEADLINE).then(|| now.saturating_add(r))
}

#[cfg(kani)]
#[kani::proof]
fn prove_portable_wait_matches_live_thaw() {
    let deadline: Option<u64> = kani::any();
    let frozen = kani::any();
    let now = kani::any();
    let wire = encode_wait(deadline, frozen);
    if deadline == Some(u64::MAX) && frozen == 0 {
        assert_eq!(wire, Err(-EOVERFLOW));
    } else {
        assert_eq!(
            decode_wait(wire.unwrap(), now),
            crate::clock::rebase_wait_deadline(deadline, frozen, now)
        );
    }
}

/// Sibling threads (runnable, then parked in `FUTEX_WAIT`). Deadlines are
/// stored relative to the frozen clock so they survive a clock change.
fn threads_blob(p: &ProcessContext, frozen: u64) -> Result<Vec<u8>, i64> {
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
            encode_wait(park, frozen)?,
            encode_wait(t.wait_deadline, frozen)?,
            t.sig_blocked,
            t.sig_pending,
            t.child_tidptr,
            t.flags,
        ]));
        b.extend(regs_blob(&t.regs));
    }
    Ok(b)
}

/// Reserve all serialized identities before allocating or publishing templates.
/// Process and zombie IDs are already reserved. A group may claim its own
/// reserved leader exactly once, whether active or in a saved queue.
fn reserve_thread_ids(ids: &mut BTreeMap<i64, ()>, leader: i64, b: &[u8], v2: bool) -> Option<()> {
    reserve_tids(
        |t| ids.insert(t, ()).is_none(),
        leader,
        b,
        thread_rec_len(v2),
    )
}

/// The id-claiming walk of `reserve_thread_ids` over `n`-byte records, with
/// the identity set behind `claim` (true = newly claimed). Kani
/// `prove_reserve_tids_rejects_duplicates` (Vec-backed `claim`): `Some`
/// iff every tid is valid, the leader appears at most once and no other
/// tid repeats or was already claimed.
fn reserve_tids(mut claim: impl FnMut(i64) -> bool, leader: i64, b: &[u8], n: usize) -> Option<()> {
    let k = ip::threads_count(b.len(), n)?;
    let mut leader_seen = false;
    for i in 0..=k {
        let tid = thread_blob_tid(b, n, i)?;
        if tid as i64 == leader {
            if core::mem::replace(&mut leader_seen, true) {
                return None;
            }
        } else if !claim(tid as i64) {
            return None;
        }
    }
    Some(())
}

/// Thread id `i` of a thread blob with `n`-byte records: `i == 0` is the
/// active tid, `i >= 1` the tid of record `i - 1`. Total (Kani
/// `prove_thread_blob_tid_total`): `None` past the blob or for a tid
/// outside `1..=i32::MAX`.
fn thread_blob_tid(b: &[u8], n: usize, i: usize) -> Option<u64> {
    let at = match i.checked_sub(1) {
        None => 0,
        Some(r) => r.checked_mul(n)?.checked_add(8)?,
    };
    let w = b.get(at..at.checked_add(8)?)?;
    let tid = u64::from_le_bytes(w.try_into().ok()?);
    (1..=i32::MAX as u64).contains(&tid).then_some(tid)
}

/// The word fields of one untrusted thread record, validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ThreadRec {
    tid: u64,
    /// `None`: runnable; `Some(uaddr)`: parked in `FUTEX_WAIT` on `uaddr`.
    futex: Option<u64>,
    park_wire: u64,
    wait_wire: u64,
    sig_blocked: u64,
    sig_pending: u64,
    child_tidptr: u64,
    flags: u64,
}

/// Total validation of a thread record's word header (Kani
/// `prove_thread_rec_check_total`): valid tid, user clear-tid pointer, u32
/// flags, SIGKILL/SIGSTOP never blocked, runnable with no futex/deadline or
/// parked on an aligned non-null user futex word.
fn thread_rec_check(rec: &[u8]) -> Option<ThreadRec> {
    let hdr = rec.get(..THREAD_WORDS * 8)?;
    let w = |i: usize| word(hdr, i);
    let tid = thread_blob_tid(hdr, 0, 0)?;
    let user = |a: u64| a <= hal::uaccess::USER_MAX;
    let (kind, uaddr) = (w(1), w(2));
    if !user(w(7)) || w(8) > u32::MAX as u64 {
        return None;
    }
    let futex = match kind {
        0 if uaddr == 0 && w(3) == NO_DEADLINE => None,
        1 if uaddr % 4 == 0 && uaddr != 0 && user(uaddr) => Some(uaddr),
        _ => return None,
    };
    Some(ThreadRec {
        tid,
        futex,
        park_wire: w(3),
        wait_wire: w(4),
        sig_blocked: w(5) & !((1 << (9 - 1)) | (1 << (19 - 1))),
        sig_pending: w(6),
        child_tidptr: w(7),
        flags: w(8),
    })
}

/// Apply an untrusted thread blob: distinct user-range tids other than the
/// active one, user registers, aligned user futex words, user clear-tid
/// pointers, SIGKILL/SIGSTOP never blocked.
fn apply_threads(p: &mut ProcessContext, b: &[u8], mono_ns: u64, v2: bool) -> Option<()> {
    let n = thread_rec_len(v2);
    // Verus `image_parse::threads_count`: whole records only, at most
    // MAX_IMAGE_THREADS, so every chunk below is a full record.
    ip::threads_count(b.len(), n)?;
    // The thread that froze (whose registers are the snapshot's).
    let active = thread_blob_tid(b, n, 0)?;
    let mut table = crate::thread::ThreadTable::new(p.vpid as u64);
    if active != p.vpid as u64 {
        table.spawn_thread_as(active, 0, 0);
    }
    let mut leader_placeholder = active != p.vpid as u64;
    p.runnable.clear();
    p.futex_parked.clear();
    for rec in b.get(8..)?.chunks_exact(n) {
        let r = thread_rec_check(rec)?;
        let tid = r.tid;
        if table.threads.contains_key(&tid) && !(tid == p.vpid as u64 && leader_placeholder) {
            return None;
        }
        if tid == p.vpid as u64 {
            leader_placeholder = false;
        }
        let regs = regs_from_blob(rec.get(THREAD_WORDS * 8..)?, v2)?;
        let t = SavedThread {
            owner_turn: false,
            tid,
            wait_deadline: decode_wait(r.wait_wire, mono_ns),
            sig_blocked: r.sig_blocked,
            sig_pending: r.sig_pending,
            regs,
            child_tidptr: r.child_tidptr,
            flags: r.flags,
        };
        table.spawn_thread_as(tid, regs.rsp, regs.fs_base);
        match r.futex {
            None => p.runnable.push_back(t),
            Some(uaddr) => p
                .futex_parked
                .push((uaddr, decode_wait(r.park_wire, mono_ns), t)),
        }
    }
    p.threads = table;
    p.active_tid = active;
    Some(())
}

fn in_vdso(va: u64) -> bool {
    (crate::vdso::VVAR_ADDR..crate::vdso::VDSO_ADDR + PAGE_SIZE).contains(&va)
}

/// Bounded little-endian reader over an untrusted blob.
struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8]) -> Self {
        Rd { b, i: 0 }
    }
    fn u64(&mut self) -> Option<u64> {
        let s = self.b.get(self.i..self.i.checked_add(8)?)?;
        self.i += 8;
        Some(u64::from_le_bytes(s.try_into().ok()?))
    }
    /// Check the wire budget before allocating a counted table. Each row
    /// occupies at least `row_bytes` bytes after the count word.
    fn table_count(&mut self, max: usize, row_bytes: usize) -> Option<usize> {
        let count = usize::try_from(self.u64()?).ok()?;
        let budget = self.b.len().checked_sub(self.i)?.checked_div(row_bytes)?;
        (count <= max && count <= budget).then_some(count)
    }
    fn bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = self.u64()? as usize;
        if n > max {
            return None;
        }
        let s = self.b.get(self.i..self.i.checked_add(n)?)?;
        self.i += n;
        Some(s)
    }
    fn done(&self) -> bool {
        self.i == self.b.len()
    }
}

fn put_bytes(b: &mut Vec<u8>, s: &[u8]) {
    b.extend((s.len() as u64).to_le_bytes());
    b.extend_from_slice(s);
}

/// Most bytes one pipe may carry through an image (the Linux default
/// pipe capacity is 64 KiB; resized pipes up to 1 MiB).
const MAX_PIPE_BYTES: usize = 1 << 20;
const MAX_IMAGE_OBJECTS: usize = 4096;

const FD_CONSOLE: u64 = 0;
const FD_FILE: u64 = 1;
const FD_PIPE_R: u64 = 2;
const FD_PIPE_W: u64 = 3;
const FD_EVENT: u64 = 4;
const FD_RESET: u64 = 5;
/// A regular file whose open file description (offset, O_APPEND, access
/// mode) is shared by several fds of the tree (dup/fork): `x` is an
/// `OBJ_FILE` id. Unshared files keep the `FD_FILE` encoding, so images
/// without sharing are unchanged and older kernels reject only the new kind.
const FD_FILE_OFD: u64 = 6;
const OBJ_PIPE: u64 = ip::OBJ_PIPE;
const OBJ_EVENT: u64 = ip::OBJ_EVENT;
const OBJ_FILE: u64 = ip::OBJ_FILE;
/// An open regular file deleted before the freeze: `x` is its `OBJ_ORPHAN`
/// (payload) id, `y` = `OBJ_FILE` id << 1 | writable, the path its last name.
const FD_ORPHAN: u64 = 7;
const FD_EPOLL: u64 = 8;
const FD_PAIR: u64 = 9;
// Version 2 uses the top two target bits for a pair reference and its endpoint.
const WATCH_PAIR: u64 = 1 << 63;
const WATCH_SIDE: u64 = 1 << 62;
/// The bytes of a deleted, still open file (`a` = mode), inline: older
/// images only (import still accepts them, capped at `MAX_INLINE_ORPHAN`).
const OBJ_ORPHAN: u64 = ip::OBJ_ORPHAN;
const MAX_INLINE_ORPHAN: usize = 64 << 20;
/// A deleted, still open file (`a` = mode, `b` = length): its contents as
/// the image's ordinary digest-checked, deduplicated page bodies, so its
/// size is bounded only by the image and the importer's quota. The table
/// has one entry per page: 0 (a zero page) or 1 + the body's digest.
const OBJ_ORPHAN_PAGES: u64 = ip::OBJ_ORPHAN_PAGES;

/// `FD_FILE` flag word: bit 0 writable, bit 1 O_APPEND, bits 2..5 the
/// stored access mode + 1 (0 = unknown; older images).
fn file_flags(writable: bool, off: &FileOff) -> u64 {
    writable as u64 | (off.append() as u64) << 1 | u64::from(off.acc_raw()) << 2
}

fn file_off_from(off: u64, flags: u64) -> Option<FileOff> {
    if !ip::file_off_ok(off, flags) {
        return None;
    }
    let o = FileOff::new(off as usize);
    o.set_append(flags & 2 != 0);
    o.set_acc_raw((flags >> 2) as u8);
    Some(o)
}

/// Shared kernel objects (pipes, eventfds) of an exported tree, numbered by
/// first appearance so members keep sharing them after IMPORT.
#[derive(Default)]
struct ObjOut {
    locals: BTreeMap<usize, LocalSocket>,
    ids: BTreeMap<usize, u64>,
    blob: Vec<u8>,
    n: u64,
    /// Page bodies objects reference (moved into the image's bodies).
    bodies: BTreeMap<crate::cas::CasDigest, Vec<u8>>,
}

impl ObjOut {
    fn capture_locals(&mut self, p: &ProcessContext) {
        for e in p.fds.iter().flatten() {
            if let FdEntry::Local(s) = e {
                self.locals
                    .entry(Arc::as_ptr(&s.inbox) as usize)
                    .or_insert_with(|| s.clone());
            }
        }
    }
    fn pair(&mut self, s: &LocalSocket) -> Result<(u64, u64), i64> {
        let other = self
            .locals
            .get(&(s.peer().as_ptr() as usize))
            .ok_or(-EINVAL)?
            .clone();
        let key = |x: &LocalSocket| Arc::as_ptr(&x.inbox) as usize;
        if key(s) == key(&other)
            || other.peer().as_ptr() != Arc::as_ptr(&s.inbox)
            || s.pair_identity.is_none()
            || !s.portable_private
            || !other.portable_private
            || other.pair_identity.is_none()
            || s.stream != other.stream
        {
            return Err(-EINVAL);
        }
        let side = u64::from(key(s) > key(&other));
        let ends = if side == 0 { [s, &other] } else { [&other, s] };
        if let Some(&id) = self.ids.get(&key(ends[0])) {
            return Ok((id, side));
        }
        let mut flags = u64::from(s.stream);
        let mut data = Vec::new();
        for (i, (e, peer)) in ends.iter().zip(ends.iter().rev()).enumerate() {
            let l = e.link.lock();
            if !Arc::ptr_eq(&l.tx_eof, &peer.link.lock().rx_eof) {
                return Err(-EINVAL);
            }
            flags |=
                u64::from(e.nonblocking.load(core::sync::atomic::Ordering::Acquire)) << (1 + i);
            flags |= u64::from(l.rx_eof.load(core::sync::atomic::Ordering::Acquire)) << (3 + i);
            let q = e.inbox.lock();
            if q.len() > PACKET_SLOTS {
                return Err(-EINVAL);
            }
            data.extend(words(&[q.len() as u64]));
            for packet in q.iter() {
                if packet.data.len() > PACKET_MAX
                    || !packet.rights.is_empty()
                    || packet.from.is_some()
                {
                    return Err(-EINVAL);
                }
                put_bytes(&mut data, &packet.data);
            }
        }
        Ok((
            self.id(key(ends[0]), |o| {
                o.extend(words(&[ip::OBJ_PAIR, flags, 0, 0]));
                put_bytes(o, &data);
            }),
            side,
        ))
    }
    fn id(&mut self, ptr: usize, write: impl FnOnce(&mut Vec<u8>)) -> u64 {
        if let Some(&i) = self.ids.get(&ptr) {
            return i;
        }
        let i = self.n;
        self.n += 1;
        self.ids.insert(ptr, i);
        write(&mut self.blob);
        i
    }
    fn finish(self) -> Vec<u8> {
        self.finish_with_bodies().0
    }
    fn finish_with_bodies(self) -> (Vec<u8>, BTreeMap<crate::cas::CasDigest, Vec<u8>>) {
        let mut b = words(&[self.n]);
        b.extend(self.blob);
        (b, self.bodies)
    }
}

/// The FD table and cwd. Sockets (connections to the outside) become
/// `ECONNRESET` ends, as on thaw; epoll watches require a representable eventfd interest.
fn fds_blob(
    p: &ProcessContext,
    objs: &mut ObjOut,
    vfs: Option<&crate::vfs::VfsSnapshot>,
) -> Result<Vec<u8>, i64> {
    let mut b = Vec::new();
    put_bytes(&mut b, p.cwd.as_bytes());
    objs.capture_locals(p);
    let open: Vec<usize> = (0..p.fds.len()).filter(|&f| p.fds[f].is_some()).collect();
    b.extend(words(&[open.len() as u64]));
    for fd in open {
        let e = p.fds[fd].as_ref().expect("filtered");
        // Images carry names (as frozen), never in-memory fd handle keys.
        let name = match e {
            FdEntry::File { path, .. } => vfs
                .and_then(|v| v.handle_name(path))
                .map_or_else(|| p.fd_name(path).0, |n| n.0),
            _ => String::new(),
        };
        let orphan = match e {
            FdEntry::File { path, .. } => vfs.and_then(|v| v.orphan_payload(path)),
            _ => None,
        };
        let (kind, x, y, path): (u64, u64, u64, &[u8]) = match e {
            // Never restore a path capability by reopening a mutable name.
            FdEntry::Path(_) => return Err(-95),
            FdEntry::ConsoleOut => (FD_CONSOLE, 0, 0, &[]),
            FdEntry::File {
                path: key,
                offset,
                writable,
            } if orphan.is_some() => {
                let (data, mode) = orphan.expect("guarded");
                let ino = crate::vfs::handle_ino(key).ok_or(-EINVAL)?;
                // Odd keys never collide with (aligned) object pointers.
                let key = ((ino as usize) << 1) | 1;
                if !objs.ids.contains_key(&key) {
                    let mut table = Vec::with_capacity(data.page_count() * 33);
                    for i in 0..data.page_count() {
                        let mut pg = alloc::vec![0u8; crate::snapshot_image::PAGE];
                        let src = data.page(i);
                        pg[..src.len()].copy_from_slice(src);
                        if pg.iter().all(|&b| b == 0) {
                            table.push(0);
                            continue;
                        }
                        let d = crate::cas::CasDigest::image_key(&pg);
                        table.push(1);
                        for x in d.0 {
                            table.extend(x.to_le_bytes());
                        }
                        if !crate::snapshot_image::put_body(&mut objs.bodies, d, &pg) {
                            return Err(-5); // EIO: digest collision
                        }
                    }
                    objs.id(key, |o| {
                        o.extend(words(&[
                            OBJ_ORPHAN_PAGES,
                            mode as u64,
                            data.len() as u64,
                            0,
                        ]));
                        put_bytes(o, &table);
                    });
                }
                let oid = objs.ids[&key];
                let fid = objs.id(Arc::as_ptr(&offset.0) as usize, |o| {
                    o.extend(words(&[
                        OBJ_FILE,
                        offset.get() as u64,
                        file_flags(false, offset),
                        0,
                        0,
                    ]));
                });
                (FD_ORPHAN, oid, fid << 1 | *writable as u64, name.as_bytes())
            }
            FdEntry::File {
                offset, writable, ..
            } if Arc::strong_count(&offset.0) > 1 => {
                let id = objs.id(Arc::as_ptr(&offset.0) as usize, |o| {
                    o.extend(words(&[
                        OBJ_FILE,
                        offset.get() as u64,
                        file_flags(false, offset),
                        0,
                        0,
                    ]));
                });
                (FD_FILE_OFD, id, *writable as u64, name.as_bytes())
            }
            FdEntry::File {
                offset, writable, ..
            } => (
                FD_FILE,
                offset.get() as u64,
                file_flags(*writable, offset),
                name.as_bytes(),
            ),
            FdEntry::PipeRead(PipeReader(pp, _)) | FdEntry::PipeWrite(pp) => {
                let id = objs.id(Arc::as_ptr(pp) as usize, |o| {
                    let g = pp.lock();
                    let (a, c) = g.data.as_slices();
                    o.extend(words(&[
                        OBJ_PIPE,
                        g.read_nonblocking as u64,
                        g.write_nonblocking as u64,
                        0,
                        (a.len() + c.len()) as u64,
                    ]));
                    o.extend_from_slice(a);
                    o.extend_from_slice(c);
                });
                let k = if matches!(e, FdEntry::PipeRead(_)) {
                    FD_PIPE_R
                } else {
                    FD_PIPE_W
                };
                (k, id, 0, &[])
            }
            FdEntry::EventFd(ev) => {
                let id = objs.id(Arc::as_ptr(ev) as usize, |o| {
                    let g = ev.lock();
                    o.extend(words(&[
                        OBJ_EVENT,
                        g.count,
                        g.semaphore as u64,
                        g.nonblocking as u64,
                        0,
                    ]));
                });
                (FD_EVENT, id, 0, &[])
            }
            FdEntry::Local(s) if s.pair_identity.is_some() && s.peer().strong_count() != 0 => {
                let (x, y) = objs.pair(s)?;
                (FD_PAIR, x, y, &[])
            }
            FdEntry::Local(_) | FdEntry::Socket(_) | FdEntry::Reset => (FD_RESET, 0, 0, &[]),
            FdEntry::Epoll(ep) => {
                let list = ep.lock();
                if list.len() > MAX_FDS {
                    return Err(-EINVAL);
                }
                let mut rows = words(&[list.len() as u64]);
                let mut version = 1;
                for i in list.iter() {
                    if let Some(Some(FdEntry::Local(s))) = p.fds.get(i.fd as usize) {
                        if !identity_matches(
                            Some(i.event_identity.as_ref().ok_or(-EINVAL)?),
                            s.pair_identity.as_ref(),
                        ) || !pair_watch_ok(i.events as u64, i.reported as u64, i.level)
                        {
                            return Err(-EINVAL);
                        }
                        version = 2;
                        let (id, side) = objs.pair(s)?;
                        rows.extend(words(&[
                            i.fd as u64,
                            WATCH_PAIR | (side * WATCH_SIDE) | id,
                            i.events as u64,
                            i.data,
                            i.reported as u64,
                            i.level,
                        ]));
                        continue;
                    }
                    let Some(Some(FdEntry::EventFd(ev))) = p.fds.get(i.fd as usize) else {
                        return Err(-EINVAL);
                    };
                    let g = ev.lock();
                    if !event_watch_ok(i.events as u64, i.reported as u64, i.level)
                        || !Arc::ptr_eq(i.event_identity.as_ref().ok_or(-EINVAL)?, &g.identity)
                    {
                        return Err(-EINVAL);
                    }
                    let target = objs.id(Arc::as_ptr(ev) as usize, |o| {
                        o.extend(words(&[
                            OBJ_EVENT,
                            g.count,
                            g.semaphore as u64,
                            g.nonblocking as u64,
                            0,
                        ]))
                    });
                    rows.extend(words(&[
                        i.fd as u64,
                        target,
                        i.events as u64,
                        i.data,
                        i.reported as u64,
                        i.level,
                    ]));
                }
                let id = objs.id(Arc::as_ptr(ep) as usize, |o| {
                    o.extend(words(&[ip::OBJ_EPOLL, version, 0, 0]));
                    put_bytes(o, &rows);
                });
                (FD_EPOLL, id, 0, &[])
            }
            FdEntry::SignalFd(_) => return Err(-EINVAL),
        };
        b.extend(words(&[fd as u64, p.fd_cloexec[fd] as u64, kind, x, y]));
        put_bytes(&mut b, path);
    }
    Ok(b)
}

// RDHUP is inert for eventfd (no peer), but retain the requested bit.
fn event_watch_ok(events: u64, reported: u64, level: u64) -> bool {
    const ET: u64 = 1 << 31;
    events & !(ET | 0x2000) == 1
        && if events & ET == 0 {
            reported == 0 && level == 0
        } else {
            // Last sampled count is independent of current count. EAGAIN can
            // clear reported without changing level, but IN requires a sample > 0.
            level < u64::MAX && (reported == 0 || (reported == 1 && level != 0))
        }
}

fn pair_watch_ok(events: u64, reported: u64, level: u64) -> bool {
    events & !(0x80002005) == 0
        && reported & !((events & 5) | 0x10) == 0
        && level <= PACKET_SLOTS as u64
        && (events >> 31 != 0 || (level == 0 && reported == 0))
}

enum Obj {
    Pair([LocalSocket; 2]),
    Epoll(Arc<SpinLock<Vec<EpollItem>>>),
    /// The buffer and its read-end liveness token (only imported read ends
    /// keep it, so a pipe with no reader in the image gives `EPIPE`).
    Pipe(Arc<pipe_wake::PipeCell<PipeBuf>>, Arc<()>),
    Event(Arc<pipe_wake::PipeCell<EventCounter>>),
    File(FileOff),
    Orphan(FileRef, u16),
}

impl Obj {
    /// The `OBJ_*` kind word this object was decoded from (both orphan
    /// encodings decode to `OBJ_ORPHAN`).
    fn kind(&self) -> u64 {
        match self {
            Obj::Pair(_) => ip::OBJ_PAIR,
            Obj::Epoll(_) => ip::OBJ_EPOLL,
            Obj::Pipe(..) => OBJ_PIPE,
            Obj::Event(_) => OBJ_EVENT,
            Obj::File(_) => OBJ_FILE,
            Obj::Orphan(..) => OBJ_ORPHAN,
        }
    }
}

/// The object-table slots an fd record `(kind, x, y)` references, resolved
/// against `kinds` (the kind of each object of THIS image, in order).
/// Total (Kani `prove_fd_refs_resolve_in_image`): `Some([p, s])` means
/// every returned slot is `< kinds.len()` and holds exactly the kind the fd
/// kind requires; any unknown fd kind, out-of-table or wrong-kind
/// reference, or bad endpoint/flag word is `None` (import `EINVAL`).
fn fd_refs(kind: u64, x: u64, y: u64, kinds: &[u64]) -> Option<[Option<usize>; 2]> {
    let at = |i: u64, want: u64| -> Option<usize> {
        let i = usize::try_from(i).ok()?;
        (*kinds.get(i)? == want).then_some(i)
    };
    Some(match kind {
        FD_CONSOLE | FD_RESET | FD_FILE => [None, None],
        FD_FILE_OFD if y <= 1 => [Some(at(x, OBJ_FILE)?), None],
        FD_ORPHAN => [Some(at(x, OBJ_ORPHAN)?), Some(at(y >> 1, OBJ_FILE)?)],
        FD_PIPE_R | FD_PIPE_W => [Some(at(x, OBJ_PIPE)?), None],
        FD_EPOLL if y == 0 => [Some(at(x, ip::OBJ_EPOLL)?), None],
        FD_EVENT => [Some(at(x, OBJ_EVENT)?), None],
        FD_PAIR if y < 2 => [Some(at(x, ip::OBJ_PAIR)?), None],
        _ => return None,
    })
}

/// `bodies`: the image's page bodies; `budget`: most bytes all orphans
/// together may hold (the importer's free quota, checked before allocating;
/// `over_quota` is set when that is what refused the blob).
fn objects_from_blob(
    b: &[u8],
    bodies: &BTreeMap<crate::cas::CasDigest, Vec<u8>>,
    mut budget: usize,
    over_quota: &mut bool,
) -> Option<Vec<Obj>> {
    let mut r = Rd::new(b);
    let n = r.table_count(MAX_IMAGE_OBJECTS, 5 * 8)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let (kind, a, bb, c, data) = obj_header(&mut r)?;
        let flag = ip::flag_word;
        out.push(match kind {
            OBJ_PIPE => {
                let token = Arc::new(());
                let buf = Arc::new(pipe_wake::PipeCell::new(PipeBuf {
                    serial: 0,
                    data: data.iter().copied().collect(),
                    writers: 0,
                    readers: Arc::downgrade(&token),
                    read_nonblocking: flag(a)?,
                    write_nonblocking: flag(bb)?,
                    _kobj: crate::linux_abi::KOBJS.charge_forced(2),
                }));
                Obj::Pipe(buf, token)
            }
            // eventfd counters never reach u64::MAX (write returns EINVAL).
            ip::OBJ_PAIR => {
                let mut rows = Rd::new(data);
                let mut queue = || {
                    let n = rows.table_count(PACKET_SLOTS, 8)?;
                    let mut q = VecDeque::new();
                    for _ in 0..n {
                        q.push_back(Packet::new(rows.bytes(PACKET_MAX)?.to_vec(), None));
                    }
                    Some(Arc::new(pipe_wake::PipeCell::new(q)))
                };
                let (x, y) = (queue()?, queue()?);
                if !rows.done() {
                    return None;
                }
                let (left, right) = Link::pair(Arc::downgrade(&y), Arc::downgrade(&x));
                let end = |i: u32, inbox, link: Arc<SpinLock<Link>>| {
                    let mut l = link.lock();
                    l.kobj = Some(KOBJS.charge_forced(1));
                    l.rx_eof.store(
                        a & (1 << (3 + i)) != 0,
                        core::sync::atomic::Ordering::Release,
                    );
                    drop(l);
                    LocalSocket {
                        inbox,
                        link,
                        stream: a & 1 != 0,
                        nonblocking: Arc::new(core::sync::atomic::AtomicBool::new(
                            a & (1 << (1 + i)) != 0,
                        )),
                        unix: None,
                        portable_private: true,
                        pair_identity: Some(Arc::new(())),
                    }
                };
                Obj::Pair([end(0, x, left), end(1, y, right)])
            }
            ip::OBJ_EPOLL => {
                let mut rows = Rd::new(data);
                let n = rows.table_count(MAX_FDS, if a == 0 { 32 } else { 48 })?;
                let mut list = Vec::<EpollItem>::with_capacity(n);
                let mut saw_pair = false;
                for _ in 0..n {
                    let (fd, target, events, data) =
                        (rows.u64()?, rows.u64()?, rows.u64()?, rows.u64()?);
                    let (reported, level) = if a == 0 {
                        (0, 0)
                    } else {
                        (rows.u64()?, rows.u64()?)
                    };
                    if fd >= MAX_FDS as u64 || list.iter().any(|i| i.fd == fd as i32) {
                        return None;
                    }
                    let identity = if target & WATCH_PAIR != 0 && a == 2 {
                        saw_pair = true;
                        if !pair_watch_ok(events, reported, level) {
                            return None;
                        }
                        let Obj::Pair(pair) = out.get((target & (WATCH_SIDE - 1)) as usize)? else {
                            return None;
                        };
                        pair.get(usize::from(target & WATCH_SIDE != 0))?
                            .pair_identity
                            .clone()?
                    } else {
                        let Obj::Event(ev) = out.get(usize::try_from(target).ok()?)? else {
                            return None;
                        };
                        let g = ev.lock();
                        if !event_watch_ok(events, reported, level)
                            || (a == 0 && (g.count != 0 || events & 0x2000 != 0))
                        {
                            return None;
                        }
                        g.identity.clone()
                    };
                    list.push(EpollItem {
                        event_identity: Some(identity),
                        fd: fd as i32,
                        events: events as u32,
                        data,
                        reported: reported as u32,
                        level,
                    });
                }
                if !rows.done() || (a == 2 && !saw_pair) {
                    return None;
                }
                Obj::Epoll(Arc::new(SpinLock::new(list)))
            }
            OBJ_EVENT => Obj::Event(Arc::new(pipe_wake::PipeCell::new(EventCounter {
                identity: Arc::new(()),
                count: a,
                semaphore: flag(bb)?,
                nonblocking: flag(c)?,
                _kobj: crate::linux_abi::KOBJS.charge_forced(1),
            }))),
            OBJ_FILE => Obj::File(file_off_from(a, bb)?),
            OBJ_ORPHAN => {
                let Some(left) = ip::budget_take(budget, data.len()) else {
                    *over_quota = true;
                    return None;
                };
                budget = left;
                Obj::Orphan(Arc::new(FileData::from_bytes(data)?), a as u16)
            }
            OBJ_ORPHAN_PAGES => {
                let len = usize::try_from(bb).unwrap_or(usize::MAX);
                let Some(left) = ip::budget_take(budget, len) else {
                    *over_quota = true;
                    return None;
                };
                budget = left;
                Obj::Orphan(Arc::new(orphan_from_pages(data, len, bodies)?), a as u16)
            }
            _ => return None,
        });
    }
    r.done().then_some(out)
}

/// Most payload bytes an object record of kind word `k` may carry.
const fn obj_data_max(k: u64) -> usize {
    match k {
        OBJ_ORPHAN => MAX_INLINE_ORPHAN,
        OBJ_ORPHAN_PAGES => crate::snapshot_image::MAX_BLOB,
        _ => MAX_PIPE_BYTES,
    }
}

/// One object record header plus its borrowed payload (no allocation).
/// Total (Kani `prove_obj_header_total`): `Some((kind, a, b, c, data))`
/// means `kind` is the record's own kind word accepted by
/// `image_parse::obj_kind`, `data` fits that kind's bound, and the reader
/// stayed inside the blob.
#[allow(clippy::type_complexity)]
fn obj_header<'a>(r: &mut Rd<'a>) -> Option<(u64, u64, u64, u64, &'a [u8])> {
    let (k, a, bb, c) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?);
    let data = r.bytes(obj_data_max(k))?;
    Some((ip::obj_kind(k, a, bb, c, data.is_empty())?, a, bb, c, data))
}

/// An orphan's contents from its page table (untrusted): exactly one entry
/// per page of `len`, known bodies only, the tail past `len` zero.
fn orphan_from_pages(
    table: &[u8],
    len: usize,
    bodies: &BTreeMap<crate::cas::CasDigest, Vec<u8>>,
) -> Option<FileData> {
    let mut f = FileData::new();
    f.set_len(len)?;
    let mut r = table;
    // Verus `image_parse`: `page_len` gives 0 < n <= PG with off + n <=
    // len (`lemma_walk_step`: offsets are k * PG, ending at len), and
    // `orphan_entry` never consumes more than the table has left.
    let mut off = 0;
    while off < len {
        let n = ip::page_len(len, off);
        let (&tag, rest) = r.split_first()?;
        let used = ip::orphan_entry(rest.len(), tag)?;
        let (dig, rest) = rest.split_at(used);
        r = rest;
        if used == ip::DIGEST_BYTES {
            let mut d = [0u64; 4];
            for (w, c) in d.iter_mut().zip(dig.chunks_exact(8)) {
                *w = u64::from_le_bytes(c.try_into().ok()?);
            }
            let body = bodies.get(&crate::cas::CasDigest(d))?;
            if body.get(n..)?.iter().any(|&b| b != 0) {
                return None;
            }
            f.write_at(off, &body[..n])?;
        }
        off += n;
    }
    r.is_empty().then_some(f)
}

/// An absolute, NUL-free UTF-8 path from untrusted bytes.
fn abs_path(b: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(b).ok()?;
    (s.starts_with('/') && !s.contains('\0')).then_some(s)
}

/// FD blob header: the cwd and the record count. Total (Kani
/// `prove_fd_blob_records_total`): the cwd is absolute and the count is at
/// most `MAX_FDS`.
fn fd_table_header<'a>(r: &mut Rd<'a>) -> Option<(&'a str, usize)> {
    let cwd = abs_path(r.bytes(crate::snapshot_image::MAX_PATH)?)?;
    let n = usize::try_from(r.u64()?).ok()?;
    (n <= MAX_FDS).then_some((cwd, n))
}

/// One untrusted FD record, validated without touching any table.
#[derive(Debug, PartialEq, Eq)]
struct FdRec<'a> {
    fd: usize,
    cloexec: bool,
    kind: u64,
    x: u64,
    y: u64,
    /// The record's absolute path (file kinds), `None` for path-less kinds.
    path: Option<&'a str>,
}

/// Decode one FD record. Total (Kani `prove_fd_blob_records_total`):
/// `Some` means `fd < MAX_FDS`, the close-on-exec word was 0/1, and file
/// kinds (and only they) carry an absolute NUL-free path.
fn fd_record<'a>(r: &mut Rd<'a>) -> Option<FdRec<'a>> {
    let (fd, ce, kind, x, y) = (r.u64()?, r.u64()?, r.u64()?, r.u64()?, r.u64()?);
    let raw = r.bytes(crate::snapshot_image::MAX_PATH)?;
    let has_path = kind == FD_FILE || kind == FD_FILE_OFD || kind == FD_ORPHAN;
    if !ip::fd_rec_ok(fd, MAX_FDS, ce, has_path, raw.is_empty()) {
        return None;
    }
    let path = if has_path { Some(abs_path(raw)?) } else { None };
    Some(FdRec {
        fd: usize::try_from(fd).ok()?,
        cloexec: ce == 1,
        kind,
        x,
        y,
        path,
    })
}

/// Replace `p`'s FD table and cwd from an untrusted blob. Resolve handles in
/// the template's private VFS. Pipe write ends are counted as writers.
fn apply_fds(p: &mut ProcessContext, b: &[u8], objs: &[Obj]) -> Option<()> {
    let mut r = Rd::new(b);
    let (cwd, n) = fd_table_header(&mut r)?;
    let mut fds: Vec<Option<FdEntry>> = alloc::vec![None; MAX_FDS];
    let mut cloexec = [false; MAX_FDS];
    let kinds: Vec<u64> = objs.iter().map(Obj::kind).collect();
    for _ in 0..n {
        let FdRec {
            fd,
            cloexec: ce,
            kind,
            x,
            y,
            path,
        } = fd_record(&mut r)?;
        if fds.get(fd)?.is_some() {
            return None;
        }
        let [primary, second] = fd_refs(kind, x, y, &kinds)?;
        let obj = || objs.get(primary?);
        fds[fd] = Some(match kind {
            FD_CONSOLE => FdEntry::ConsoleOut,
            FD_FILE | FD_FILE_OFD => {
                let path = path?;
                let offset = if kind == FD_FILE {
                    file_off_from(x, y)?
                } else {
                    match obj()? {
                        Obj::File(o) if y <= 1 => o.clone(),
                        _ => return None,
                    }
                };
                // By identity when the file exists here (a later rename or
                // unlink keeps the fd on it); else ops on the name fail.
                let path = match p.vfs.open_handle(path) {
                    Some((key, tok)) => {
                        offset.hold(tok);
                        key
                    }
                    None => String::from(path),
                };
                FdEntry::File {
                    path,
                    offset,
                    writable: y & 1 == 1,
                }
            }
            FD_ORPHAN => {
                let path = path?;
                let (Obj::Orphan(data, mode), Some(Obj::File(offset))) =
                    (obj()?, objs.get(second?))
                else {
                    return None;
                };
                // Charged to the importer's namespace like any open file.
                let (key, tok) = p.vfs.adopt_orphan(path, data.clone(), *mode).ok()?;
                offset.hold(tok);
                FdEntry::File {
                    path: key,
                    offset: offset.clone(),
                    writable: y & 1 == 1,
                }
            }
            FD_PIPE_R | FD_PIPE_W => match obj()? {
                Obj::Pipe(pp, t) if kind == FD_PIPE_R => {
                    FdEntry::PipeRead(PipeReader(pp.clone(), t.clone()))
                }
                Obj::Pipe(pp, _) => FdEntry::PipeWrite(pp.clone()),
                _ => return None,
            },
            FD_EPOLL if y == 0 => match obj()? {
                Obj::Epoll(ep) => FdEntry::Epoll(ep.clone()),
                _ => return None,
            },
            FD_EVENT => match obj()? {
                Obj::Event(ev) => FdEntry::EventFd(ev.clone()),
                _ => return None,
            },
            FD_PAIR if y < 2 => {
                let Obj::Pair(pair) = obj()? else { return None };
                FdEntry::Local(pair.get(usize::try_from(y).ok()?)?.clone())
            }
            FD_RESET => FdEntry::Reset,
            _ => return None,
        });
        cloexec[fd] = ce;
    }
    if !r.done() {
        return None;
    }
    // Resolve references after reading every slot, in each sharing process.
    for e in fds.iter().flatten() {
        if let FdEntry::Epoll(ep) = e {
            for i in ep.lock().iter() {
                let identity = watch_identity(fds.get(usize::try_from(i.fd).ok()?)?.as_ref()?)?;
                if !Arc::ptr_eq(&identity, i.event_identity.as_ref()?) {
                    return None;
                }
            }
        }
    }
    p.close_all_fds();
    for e in fds.iter().flatten() {
        if let FdEntry::PipeWrite(pp) = e {
            pp.lock().writers += 1;
        }
    }
    p.fds = crate::ownership::FdTable::from_slots_forced(fds, &super::super::FDS);
    p.fd_cloexec = cloexec;
    p.cwd = String::from(cwd);
    Some(())
}

fn zombies_blob(z: &[(usize, i64, i32)]) -> Vec<u8> {
    let mut v = alloc::vec![z.len() as u64];
    for &(parent, vpid, status) in z {
        v.extend_from_slice(&[parent as u64, vpid as u64, status as u32 as u64]);
    }
    words(&v)
}

fn zombies_from_blob(b: &[u8], nprocs: usize) -> Option<Vec<(usize, i64, i32)>> {
    let mut r = Rd::new(b);
    let n = r.table_count(crate::snapshot_image::MAX_PROCS, 3 * 8)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let (parent, vpid, status) = (r.u64()?, r.u64()?, r.u64()?);
        if !ip::zombie_ok(parent, nprocs, vpid, status) {
            return None;
        }
        out.push((parent as usize, vpid as i64, status as u32 as i32));
    }
    r.done().then_some(out)
}

/// Boxed: by-value 4 KiB pages made every B-tree node split a ~50 KiB
/// debug chain on the 100 KiB syscall slice (scripts/check-stack-frames.py).
type PageMap = BTreeMap<u64, Box<[u8; crate::snapshot_image::PAGE]>>;

/// A zeroed heap page, built without a 4 KiB stack temporary. The length
/// conversion cannot fail (the vec has exactly `PAGE` bytes); it is still an
/// errno, never a panic (no-panic lint).
fn heap_page() -> Result<Box<[u8; crate::snapshot_image::PAGE]>, i64> {
    alloc::vec![0u8; crate::snapshot_image::PAGE]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| -ENOMEM)
}

/// Heap copy of `src` (no stack temporary).
fn heap_copy(
    src: &[u8; crate::snapshot_image::PAGE],
) -> Result<Box<[u8; crate::snapshot_image::PAGE]>, i64> {
    let mut b = heap_page()?;
    b.copy_from_slice(src);
    Ok(b)
}
/// Pages still equal to their file: vaddr -> (path, file, offset).
type FileMap = BTreeMap<u64, (Arc<str>, FileRef, u64)>;

/// The file page `va` maps in `p` (newest VMA wins): path, data, offset, if
/// the offset lies inside the file.
fn file_source(vmas: &[Vma], va: u64) -> Option<(Arc<str>, FileRef, u64)> {
    let v = vmas.iter().rev().find(|v| v.start <= va && va < v.end)?;
    let (data, path) = (v.file_data.as_ref()?, v.file_path.as_ref()?);
    let off = v.file_off + (va - v.start);
    (off % PAGE_SIZE == 0 && (off as usize) < data.len()).then(|| (path.clone(), data.clone(), off))
}

/// Contents of file page `off` (zero past EOF).
fn file_page(data: &FileData, off: u64, out: &mut [u8; crate::snapshot_image::PAGE]) {
    out.fill(0);
    data.read_at(off as usize, out);
}

/// VMAs (as protections) and the pages of one frozen address space.
/// `shm_vmas`: indices of `MAP_SHARED` VMAs, carried by the shm blob.
fn export_space(
    p: &ProcessContext,
    pml4: u64,
    shm_vmas: &[usize],
) -> Result<(Vec<VmaRecordT>, PageMap, FileMap), i64> {
    // Kernel VMAs (newer win), then each resident page's real protection.
    let mm = p.mm();
    let mut paint = VmaPainter::default();
    for v in mm.vmas.iter() {
        paint.paint(v.start, v.end, prot_of(v.flags));
    }
    // Before the switch: an allocation failure must not leave `pml4` active.
    let mut buf = heap_page()?;
    let mut fbuf = heap_page()?;
    let active = paging::active_pml4();
    paging::switch_pml4(pml4);
    let mut resident: Vec<(u64, PageFlags)> = Vec::new();
    let walked = paging::for_each_user_page(&mut |va, f| {
        if !in_vdso(va) {
            resident.push((va, f));
        }
    });
    let mut result = walked.map_err(|_| -EINVAL);
    let mut pages = PageMap::new();
    let mut files = FileMap::new();
    if result.is_ok() {
        for &(va, f) in &resident {
            paint.paint(va, va + PAGE_SIZE, prot_of(f));
            let read = if f.0 & paging::FLAG_PRESENT == 0 {
                // PROT_NONE leaf: usercopy faults by design; read its frame.
                paging::read_prot_none_page(va, &mut buf).map_err(|_| -EFAULT)
            } else {
                let page: &mut [u8] = buf.as_mut_slice();
                uaccess::copy_from_user(va, page)
            };
            if let Err(e) = read {
                result = Err(e);
                break;
            }
            if let Some(src) = file_source(&mm.vmas, va) {
                file_page(&src.1, src.2, &mut fbuf);
                if fbuf == buf {
                    files.insert(va, src);
                    continue;
                }
            }
            match heap_copy(&buf) {
                Ok(page) => {
                    pages.insert(va, page);
                }
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
    }
    paging::switch_pml4(active);
    result?;
    // Non-resident pages of file mappings: named by file when inside it,
    // otherwise materialized (zero past EOF, or a path-less mapping).
    for (vi, v) in mm.vmas.iter().enumerate() {
        let Some(data) = v.file_data.as_ref() else {
            continue;
        };
        if shm_vmas.contains(&vi) {
            continue;
        }
        let mut va = v.start;
        while va < v.end {
            if !pages.contains_key(&va) && !files.contains_key(&va) && !in_vdso(va) {
                if pages.len() + files.len() >= crate::snapshot_image::MAX_PAGES {
                    return Err(-ENOMEM);
                }
                match file_source(&mm.vmas, va) {
                    Some(src) => {
                        files.insert(va, src);
                    }
                    None => {
                        file_page(data, v.file_off + (va - v.start), &mut buf);
                        pages.insert(va, heap_copy(&buf)?);
                    }
                }
            }
            va += PAGE_SIZE;
        }
    }
    if pages.len() + files.len() > crate::snapshot_image::MAX_PAGES {
        return Err(-ENOMEM);
    }
    Ok((paint.finish(), pages, files))
}

type VmaRecordT = crate::snapshot_image::VmaRecord;

/// Optional 7th blob of process 0: the tree's `MAP_SHARED` memory.
/// `[n_objs] ([n_pages] ([index, digest x4])*)*` for anonymous objects
/// (page bodies are the image's deduplicated bodies), then
/// `[n_maps] ([proc, start, end, prot, kind, x, file_off])*`, `kind`
/// `SHM_ANON` (`x` = object id) or `SHM_FILE` (`x` = `img.files` index: the
/// frozen file, rebound to the importer's file of that name and contents).
const SHM_ANON: u64 = ip::SHM_ANON;
const SHM_FILE: u64 = ip::SHM_FILE;
/// Most shared mappings one image may carry.
const MAX_SHM_MAPS: usize = 4096;

/// The shm blob of `snap` (empty if it has no shared memory) and, per
/// process, the indices of the VMAs it carries.
fn shm_blob(snap: &LiveSnapshot, img: &mut SnapImage) -> Result<(Vec<u8>, Vec<Vec<usize>>), i64> {
    let procs: Vec<&ProcessContext> = core::iter::once(&snap.proc)
        .chain(snap.members.iter().map(|m| &m.proc))
        .collect();
    let mut per: Vec<Vec<usize>> = alloc::vec![Vec::new(); procs.len()];
    let mut objs = Vec::new();
    let mut ids: BTreeMap<usize, u64> = BTreeMap::new();
    let mut nobj = 0u64;
    let mut maps = Vec::new();
    let mut nmaps = 0usize;
    let mut digests: BTreeMap<usize, crate::cas::CasDigest> = BTreeMap::new();
    for (pi, p) in procs.iter().enumerate() {
        for (vi, v) in p.mm().vmas.iter().enumerate() {
            let key = snap
                .file_shm
                .iter()
                .find(|(a, b, _)| *a == pi && *b == v.start)
                .map(|t| t.2.as_str());
            let (kind, x) = if let Some(o) = v.shm.as_ref() {
                let mut clash = false;
                let id = *ids.entry(Arc::as_ptr(o) as usize).or_insert_with(|| {
                    let mut table = Vec::new();
                    let mut n = 0u64;
                    o.for_each_page(|i, pg| {
                        let d = crate::cas::CasDigest::image_key(pg);
                        table.extend(words(&[i, d.0[0], d.0[1], d.0[2], d.0[3]]));
                        clash |= !crate::snapshot_image::put_body(&mut img.bodies, d, pg);
                        n += 1;
                    });
                    objs.extend(words(&[n]));
                    objs.extend(table);
                    nobj += 1;
                    nobj - 1
                });
                if clash {
                    return Err(-5); // EIO: digest collision: never alias pages
                }
                (SHM_ANON, id)
            } else if let Some(key) = key {
                // An unlinked file has no name to rebind to in another VFS.
                let (name, deleted) = snap.vfs.handle_name(key).ok_or(-EINVAL)?;
                let data = v.file_data.as_ref().ok_or(-EINVAL)?;
                if deleted {
                    return Err(-EINVAL);
                }
                let d = *digests
                    .entry(Arc::as_ptr(data) as usize)
                    .or_insert_with(|| data.digest());
                (SHM_FILE, img.file_index(&name, d) as u64)
            } else {
                continue;
            };
            nmaps += 1;
            if nmaps > MAX_SHM_MAPS {
                return Err(-ENOMEM);
            }
            maps.extend(words(&[
                pi as u64,
                v.start,
                v.end,
                prot_of(v.flags),
                kind,
                x,
                v.file_off,
            ]));
            per[pi].push(vi);
        }
    }
    if nmaps == 0 {
        return Ok((Vec::new(), per));
    }
    let mut b = words(&[nobj]);
    b.extend(objs);
    b.extend(words(&[nmaps as u64]));
    b.extend(maps);
    if b.len() > crate::snapshot_image::MAX_BLOB {
        return Err(-ENOMEM);
    }
    Ok((b, per))
}

/// One decoded shared mapping.
struct ShmMap {
    proc: usize,
    start: u64,
    end: u64,
    flags: PageFlags,
    kind: u64,
    x: usize,
    file_off: u64,
}

/// Decode an untrusted shm blob: page tables of anonymous objects (known
/// bodies, strictly increasing indices) and page-aligned mappings inside
/// a VMA of their process.
fn shm_from_blob(
    b: &[u8],
    img: &SnapImage,
) -> Option<(Vec<Vec<(u64, crate::cas::CasDigest)>>, Vec<ShmMap>)> {
    let mut r = Rd::new(b);
    let nobj = r.table_count(MAX_SHM_MAPS, 8)?;
    let mut objs = Vec::with_capacity(nobj);
    for _ in 0..nobj {
        let n = r.table_count(crate::snapshot_image::MAX_PAGES, 5 * 8)?;
        let mut pages: Vec<(u64, crate::cas::CasDigest)> = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let i = r.u64()?;
            let d = crate::cas::CasDigest([r.u64()?, r.u64()?, r.u64()?, r.u64()?]);
            let prev = pages.last().map(|l| l.0);
            if !ip::shm_page_ok(prev.is_some(), prev.unwrap_or(0), i)
                || !img.bodies.contains_key(&d)
            {
                return None;
            }
            pages.push((i, d));
        }
        objs.push(pages);
    }
    let nmaps = r.table_count(MAX_SHM_MAPS, 7 * 8)?;
    if nmaps == 0 {
        return None;
    }
    let mut maps = Vec::with_capacity(nmaps);
    for _ in 0..nmaps {
        let w: [u64; 7] = [
            r.u64()?,
            r.u64()?,
            r.u64()?,
            r.u64()?,
            r.u64()?,
            r.u64()?,
            r.u64()?,
        ];
        let [proc, start, end, prot, kind, x, file_off] = w;
        let pi = img.procs.get(proc as usize)?;
        let inside = crate::snapshot_image::contains_mapping(&pi.vmas, start, end);
        if !inside
            || !ip::shm_map_ok(
                start,
                end,
                file_off,
                prot,
                kind,
                x,
                objs.len(),
                img.files.len(),
            )
        {
            return None;
        }
        maps.push(ShmMap {
            proc: proc as usize,
            start,
            end,
            flags: flags_of(prot),
            kind,
            x: x as usize,
            file_off,
        });
    }
    r.done().then_some((objs, maps))
}

/// Serialize snapshot `id` (owned by `caller`), its whole frozen tree, into
/// a sealed image.
pub(in crate::linux_abi) fn export(id: u64, caller: i64) -> Result<Vec<u8>, i64> {
    let principal = current_principal()?;
    let store = current_store().ok_or(-ENOENT)?;
    let snaps = store.snapshots.lock();
    let snap = snaps.resolve(id, caller)?;
    if snap.proc.snapshot_principal != Some(principal)
        || snap
            .members
            .iter()
            .any(|m| m.proc.snapshot_principal != Some(principal))
    {
        return Err(-EPERM);
    }
    // The root is not in members. Never emit a tree live import cannot accept.
    if snap.members.len() >= MAX_IMAGE_TREE {
        return Err(-EOVERFLOW);
    }
    // Shared memory lives in objects, not in the frozen page tables: the
    // shm blob carries it (anonymous objects as page bodies, file objects
    // by the frozen file).
    let frozen = snap.frozen_mono_ns;
    let mut img = SnapImage {
        workspace: Some(snap.vfs.encode_portable_delta().map_err(|e| e.to_errno())?),
        mono_ns: frozen,
        ..Default::default()
    };
    let (shm, shm_vmas) = shm_blob(snap, &mut img)?;
    let mut objs = ObjOut::default();
    objs.capture_locals(&snap.proc);
    for m in &snap.members {
        objs.capture_locals(&m.proc);
    }
    // Whole-file digests, once per distinct file object.
    let mut digests: BTreeMap<usize, crate::cas::CasDigest> = BTreeMap::new();
    let procs = core::iter::once((&snap.proc, &snap.regs, snap.pml4, None)).chain(
        snap.members
            .iter()
            .map(|m| (&m.proc, &m.regs, m.pml4, Some(m.parent as u32))),
    );
    for (i, (p, regs, pml4, parent)) in procs.enumerate() {
        let (vmas, pages, files) = export_space(p, pml4, &shm_vmas[i])?;
        img.procs.push(ProcImage {
            parent,
            vpid: p.vpid,
            blobs: alloc::vec![
                regs_blob(regs),
                state_blob(p, frozen),
                threads_blob(p, frozen)?,
                fds_blob(p, &mut objs, Some(&snap.vfs))?,
            ],
            vmas,
            pages: Vec::new(),
        });
        let mut by_file: Vec<(u64, PageBody)> = Vec::with_capacity(files.len());
        for (va, (path, data, off)) in &files {
            let d = *digests
                .entry(Arc::as_ptr(data) as usize)
                .or_insert_with(|| data.digest());
            let file = img.file_index(path, d);
            by_file.push((*va, PageBody::File { file, off: *off }));
        }
        for (va, data) in &pages {
            if !img.push_page(i, *va, data) {
                return Err(-5); // EIO: digest collision: never alias pages
            }
        }
        // Pages stay strictly increasing by vaddr.
        let pg = &mut img.procs[i].pages;
        pg.extend(by_file);
        pg.sort_unstable_by_key(|(va, _)| *va);
    }
    let (ob, bodies) = objs.finish_with_bodies();
    if ob.len() > crate::snapshot_image::MAX_BLOB {
        return Err(-ENOMEM);
    }
    for (d, b) in bodies {
        if !crate::snapshot_image::put_body(&mut img.bodies, d, &b) {
            return Err(-5); // EIO: digest collision: never alias pages
        }
    }
    img.procs[0].blobs.push(ob);
    img.procs[0].blobs.push(zombies_blob(&snap.zombies));
    if !shm.is_empty() {
        img.procs[0].blobs.push(shm);
    }
    drop(snaps);
    report_breakdown(&img);
    let body = img
        .encode_bounded(MAX_IMAGE, 8 + snapshot_seal::TAG)
        .ok_or(-ENOMEM)?;
    let (seal_k, tenant) = seal_key(principal)?;
    let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);
    // `SealKey::drop` wipes the derived key.
    drop(seal_k);
    sealed.ok_or(-ENOMEM)
}

/// `[acct]` line: where an image's bytes go (pages by mapping kind, distinct
/// bodies, kernel blobs).
fn report_breakdown(img: &SnapImage) {
    let (mut text, mut file_rw, mut anon, mut zero, mut blobs, mut by_file) =
        (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    for p in &img.procs {
        blobs += p.blobs.iter().map(|b| b.len()).sum::<usize>();
        let mut vi = 0;
        for (va, body) in &p.pages {
            while p.vmas[vi].end <= *va {
                vi += 1;
            }
            let v = &p.vmas[vi];
            match (body, &v.file, v.flags) {
                (PageBody::Zero, _, _) => zero += 1,
                (PageBody::File { .. }, _, _) => by_file += 1,
                (_, Some(_), PROT_RW) => file_rw += 1,
                (_, Some(_), _) => text += 1,
                (_, None, _) => anon += 1,
            }
        }
    }
    let bodies: usize = img.bodies.values().map(|b| b.len()).sum();
    crate::kprintln!(
        "[acct] snapshot image procs={} pages by_file={} files={} file_ro={} file_rw={} anon={} zero={} distinct_bodies={} body_bytes={} blob_bytes={} workspace_bytes={}",
        img.procs.len(),
        by_file,
        img.files.len(),
        text,
        file_rw,
        anon,
        zero,
        img.bodies.len(),
        bodies,
        blobs,
        img.workspace.as_ref().map_or(0, Vec::len)
    );
}

/// Create a frozen snapshot owned by the caller from a sealed image.
pub(in crate::linux_abi) fn import(sealed: &[u8]) -> SyscallAction {
    SyscallAction::Return(match import_inner(sealed) {
        Ok(id) => id as i64,
        Err(e) => e,
    })
}

/// Build a fresh address space holding `pi`'s pages (+ the vDSO). File pages
/// come from `files` (digest-checked): read-only ones zero-copy from the
/// shared page cache, writable ones as private copies.
fn build_space(img: &SnapImage, pi: &ProcImage, files: &[FileRef]) -> Result<u64, i64> {
    let pml4 = paging::create_user_pml4().ok_or(-ENOMEM)?;
    let active = paging::active_pml4();
    paging::switch_pml4(pml4);
    let mut built: Result<(), i64> = Ok(());
    let mut vi = 0;
    for (va, body) in &pi.pages {
        while pi.vmas[vi].end <= *va {
            vi += 1; // validate_user: every page lies in a VMA, in order
        }
        let flags = leaf_flags_of(pi.vmas[vi].flags);
        if let PageBody::File { file, off } = *body {
            // decode: `file` indexes `img.files`, resolved 1:1 into `files`.
            let data = &files[file as usize];
            if off as usize >= data.len() {
                built = Err(-EINVAL);
                break;
            }
            if pi.vmas[vi].flags != PROT_RW {
                if crate::linux_abi::map_shared_file_page(data, off as usize, *va, flags).is_none()
                {
                    built = Err(-ENOMEM);
                    break;
                }
                continue;
            }
            // Thawed private memory is the clone's: charged to memory.max.
            let Ok(frame) = mm::alloc_frame_charged() else {
                built = Err(-ENOMEM);
                break;
            };
            crate::linux_abi::fill_file_frame(&frame, data, off as usize);
            if paging::map_4k(*va, frame, flags).is_err() {
                built = Err(-ENOMEM);
                break;
            }
            continue;
        }
        let Ok(frame) = mm::alloc_frame_charged() else {
            built = Err(-ENOMEM);
            break;
        };
        match img.body(body) {
            Some(data) => {
                let _ = mm::write_frame(&frame, 0, data);
            }
            // alloc_frame_charged() already zeroed the frame (cost contract).
            None => {}
        }
        if matches!(body, PageBody::Data(_)) {
            crate::stats::add(crate::stats::Ctr::CopyBytes, PAGE_SIZE);
        }
        if paging::map_4k(*va, frame, flags).is_err() {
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
    Ok(pml4)
}

/// Most processes one imported tree may hold.
const MAX_IMAGE_TREE: usize = 64;

/// Replay into a disposable namespace before any path is resolved. Returning
/// an error drops the whole workspace without changing caller-visible names.
fn restore_workspace(caller: &mut CowVfs, img: &SnapImage) -> Result<(CowVfs, Vec<FileRef>), i64> {
    let workspace = match img.workspace.as_deref() {
        Some(delta) => {
            let mut private = caller.portable_import_target();
            private
                .apply_portable_delta(delta)
                .map_err(|e| e.to_errno())?;
            private
        }
        // Legacy images depend on the caller's current named files.
        None => caller.legacy_import_target().map_err(|e| e.to_errno())?,
    };
    let mut files: Vec<FileRef> = Vec::with_capacity(img.files.len());
    for (path, digest) in &img.files {
        let data = workspace.read_file("/", path).map_err(|_| -EINVAL)?;
        if data.digest() != *digest {
            return Err(-EINVAL);
        }
        files.push(data);
    }
    Ok((workspace, files))
}

fn import_inner(sealed: &[u8]) -> Result<u64, i64> {
    let principal = current_principal()?;
    if sealed.len() > MAX_IMAGE {
        return Err(-EINVAL);
    }
    let (seal_k, tenant) = seal_key(principal)?;
    let opened = snapshot_seal::open(&seal_k, tenant, sealed);
    // `SealKey::drop` wipes the derived key.
    drop(seal_k);
    let body = opened.map_err(|e| match e {
        SealError::WrongTenant => -EPERM,
        _ => -EINVAL,
    })?;
    let img = SnapImage::decode_with_proc_limit(body, MAX_IMAGE_TREE).map_err(|_| -EINVAL)?;
    let n = img.procs.len();
    if n == 0 || n > MAX_IMAGE_TREE {
        return Err(-EINVAL);
    }
    // Structure (parents first: checked by decode), pids, address spaces.
    let mut vpids = BTreeMap::new();
    let mut regs = Vec::with_capacity(n);
    for (i, pi) in img.procs.iter().enumerate() {
        let want = if i == 0 { 6..=7 } else { 4..=4 };
        if pi.vpid <= 0
            || pi.vpid > i32::MAX as i64
            || !want.contains(&pi.blobs.len())
            || vpids.insert(pi.vpid, ()).is_some()
        {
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
        regs.push(regs_from_blob(&pi.blobs[0], img.v2_regs).ok_or(-EINVAL)?);
    }
    let zombies = zombies_from_blob(&img.procs[0].blobs[5], n).ok_or(-EINVAL)?;
    if zombies.iter().any(|z| vpids.insert(z.1, ()).is_some()) {
        return Err(-EINVAL);
    }
    for pi in &img.procs {
        reserve_thread_ids(&mut vpids, pi.vpid, &pi.blobs[2], img.v2_regs).ok_or(-EINVAL)?;
    }
    let (shm_objs, shm_maps) = match img.procs[0].blobs.get(6) {
        Some(b) => shm_from_blob(b, &img).ok_or(-EINVAL)?,
        None => (Vec::new(), Vec::new()),
    };
    // The image may come from another boot (another host, a stepped wall
    // clock): REALTIME resyncs to the RTC when it is off by > 1 s.
    crate::linux_abi::resync_realtime();
    let mono_ns = now_ns();

    let mut g = cur_proc().lock();
    let mut s = SCHED.lock();
    let cur = g.as_mut().ok_or(-ENOSYS)?;
    if cur.snapshot_principal != Some(principal) {
        return Err(-EPERM);
    }
    ensure_session(cur, &mut s);
    let store = s.life.snapshots.clone().expect("adopted session");
    drop(s);
    // Construct the whole tree in one private namespace. Even an authentic
    // image may fail later (a stale mapped file, invalid FD, OOM, etc.).
    // No restored name or adopted orphan may ever reach the caller's VFS.
    cur.flush_wbuf();
    let (mut workspace, files) = restore_workspace(&mut cur.vfs, &img)?;
    // Orphan payloads are bounded by the importer's free delta quota before
    // any frame is allocated (adopting them charges it for real).
    let u = workspace.usage();
    let mut over_quota = false;
    let objs = objects_from_blob(
        &img.procs[0].blobs[4],
        &img.bodies,
        u.max_bytes.saturating_sub(u.bytes),
        &mut over_quota,
    )
    .ok_or(if over_quota { -28 } else { -EINVAL })?; // ENOSPC: as a write
                                                     // Quotas: each address space within the importer's limit, all pages
                                                     // within half the free frames.
    let mut need = 0u64;
    for pi in &img.procs {
        let mapped: u64 = pi.vmas.iter().map(|v| v.end - v.start).sum();
        if mapped > cur.rlimits[RLIMIT_AS].0 {
            return Err(-ENOMEM);
        }
        need += pi.pages.len() as u64 + pi.pages.len() as u64 / 256 + 8;
    }
    need += shm_objs.iter().map(|o| o.len() as u64).sum::<u64>();
    let (used, total) = mm::frame_stats();
    if need > total.saturating_sub(used) / 2 {
        return Err(-ENOMEM);
    }
    // Anonymous shared objects: one fresh charged copy each, shared by
    // every mapping of it in the tree (thaw then snapshots them CoW).
    let mut shm_arcs: Vec<Arc<crate::linux_abi::shm_anon::ShmObject>> = Vec::new();
    for pages in &shm_objs {
        let it = pages.iter().map(|(i, d)| (*i, img.bodies[d].as_slice()));
        match crate::linux_abi::shm_anon::ShmObject::from_pages(it) {
            Ok(o) => shm_arcs.push(Arc::new(o)),
            Err(_) => return Err(-ENOMEM),
        }
    }
    // Shared file mappings bind the restored file (its frozen digest was
    // checked above). Keep its handle alive until the namespace is captured.
    let mut held = Vec::new();
    let mut file_shm = Vec::new();
    // Templates; any failure drops them with their FDs closed.
    let mut tmpls: Vec<ProcessContext> = Vec::with_capacity(n);
    let mut bad = false;
    // Image bytes and the importing context cannot authorize external destinations.
    let inet_ns = inet_sys::new_namespace();
    for (pidx, pi) in img.procs.iter().enumerate() {
        let mut t = capture(cur, 0, inet_ns.clone());
        t.close_all_fds();
        t.vfs = workspace.share();
        t.vpid = pi.vpid;
        let ok = apply_fds(&mut t, &pi.blobs[3], &objs).is_some()
            && apply_state(&mut t, &pi.blobs[1], mono_ns).is_some()
            && apply_threads(&mut t, &pi.blobs[2], mono_ns, img.v2_regs).is_some();
        t.mm().vmas = pi
            .vmas
            .iter()
            .map(|v| Vma {
                start: v.start,
                end: v.end,
                flags: flags_of(v.flags),
                file_data: None,
                file_off: 0,
                file_path: None,
                shared: false,
                shm: None,
            })
            .collect();
        // Runs of file pages become file VMAs (newest wins), so a re-export
        // names them by file again.
        let mut runs: Vec<Vma> = Vec::new();
        let mut vi = 0;
        for (va, body) in &pi.pages {
            while pi.vmas[vi].end <= *va {
                vi += 1;
            }
            let PageBody::File { file, off } = *body else {
                continue;
            };
            let (data, path) = (&files[file as usize], &img.files[file as usize].0);
            let flags = flags_of(pi.vmas[vi].flags);
            if let Some(l) = runs.last_mut().filter(|l| {
                l.end == *va
                    && l.flags == flags
                    && l.file_data.as_ref().is_some_and(|d| Arc::ptr_eq(d, data))
                    && l.file_off + (l.end - l.start) == off
            }) {
                l.end += PAGE_SIZE;
                continue;
            }
            runs.push(Vma {
                start: *va,
                end: *va + PAGE_SIZE,
                flags,
                file_data: Some(data.clone()),
                file_off: off,
                file_path: Some(Arc::from(path.as_str())),
                shared: false,
                shm: None,
            });
        }
        for r in runs {
            t.mm().vmas.insert(r);
        }
        let mut ok = ok;
        let mine: Vec<&ShmMap> = shm_maps.iter().filter(|m| m.proc == pidx).collect();
        for m in mine {
            let mut v = Vma {
                start: m.start,
                end: m.end,
                flags: m.flags,
                file_data: None,
                file_off: m.file_off,
                file_path: None,
                shared: true,
                shm: None,
            };
            if m.kind == SHM_ANON {
                v.shm = Some(shm_arcs[m.x].clone());
            } else {
                let path = &img.files[m.x].0;
                match workspace.open_handle(path) {
                    Some((key, tok)) => {
                        held.push(tok);
                        file_shm.push((pidx, m.start, key));
                    }
                    None => ok = false,
                }
                v.file_data = Some(files[m.x].clone());
                v.file_path = Some(Arc::from(path.as_str()));
            }
            t.mm().vmas.insert(v);
        }
        tmpls.push(t);
        if !ok {
            bad = true;
            break;
        }
    }
    let close = |tmpls: &mut Vec<ProcessContext>| {
        for t in tmpls.iter_mut() {
            t.close_all_fds();
        }
    };
    // Object-table ownership is temporary. Both endpoints must also be in restored slots.
    if bad
        || objs.iter().any(
            |o| matches!(o,Obj::Pair(pair) if pair.iter().any(|e|Arc::strong_count(&e.link)==1)),
        )
    {
        close(&mut tmpls);
        return Err(-EINVAL);
    }
    let mut snaps = store.snapshots.lock();
    let Some((id, epoch)) = snaps.allocate() else {
        close(&mut tmpls);
        return Err(-ENOSPC);
    };
    let mut spaces: Vec<u64> = Vec::with_capacity(n);
    for pi in &img.procs {
        match build_space(&img, pi, &files) {
            Ok(p) => spaces.push(p),
            Err(e) => {
                for p in spaces {
                    let _ = paging::destroy_user_pml4(p);
                }
                close(&mut tmpls);
                return Err(e);
            }
        }
    }
    // Plain loop, not nested `zip` adapters: each adapter layer moved a
    // by-value `ProcessContext` through its own multi-KiB debug frame on the
    // syscall slice (scripts/check-stack-frames.py).
    let (mut tmpls, mut regs, mut spaces) =
        (tmpls.into_iter(), regs.into_iter(), spaces.into_iter());
    let (Some(root), Some(root_regs), Some(root_pml4)) = (tmpls.next(), regs.next(), spaces.next())
    else {
        // `decode` checked n >= 1, so all three exist; an errno, not a panic.
        return Err(-EINVAL);
    };
    let mut members = Vec::with_capacity(n.saturating_sub(1));
    for pi in img.procs.iter().skip(1) {
        let (Some(proc), Some(regs), Some(pml4)) = (tmpls.next(), regs.next(), spaces.next())
        else {
            break;
        };
        members.push(Member {
            proc,
            regs,
            pml4,
            parent: pi.parent.expect("decode: non-root has a parent") as usize,
        });
    }
    snaps.entries.insert(
        id,
        Box::new(LiveSnapshot {
            proc: root,
            regs: root_regs,
            pml4: root_pml4,
            vfs: workspace.snapshot(),
            frozen_mono_ns: mono_ns,
            fresh_pipe_floor: None,
            owner: cur.pid,
            epoch,
            members,
            zombies,
            file_shm,
        }),
    );
    drop(held);
    Ok(id)
}

// Symbolic count, cap and row width. The input slice includes truncated
// headers and payloads up to two complete shared-mapping records.
#[cfg(kani)]
#[kani::proof]
fn prove_shm_table_wire_budget() {
    let count: u64 = kani::any();
    let cap: usize = kani::any();
    let row: usize = kani::any();
    let len: usize = kani::any();
    let mut wire = [0u8; 120];
    kani::assume(len <= wire.len());
    wire[..8].copy_from_slice(&count.to_le_bytes());
    let mut reader = Rd::new(&wire[..len]);
    let got = reader.table_count(cap, row);
    let fits = len >= 8
        && row != 0
        && count as u128 <= cap as u128
        && (count as u128) * (row as u128) <= len.saturating_sub(8) as u128;
    assert_eq!(got, fits.then_some(count as usize));
    assert_eq!(reader.i, if len >= 8 { 8 } else { 0 });
}

#[cfg(test)]
mod tests {
    #[test]
    fn shm_table_count_checks_remaining_wire_before_reservation() {
        for row in [8, 24, 40, 56] {
            let mut bytes = alloc::vec![0; 8 + 2 * row];
            bytes[..8].copy_from_slice(&2u64.to_le_bytes());
            assert_eq!(super::Rd::new(&bytes).table_count(2, row), Some(2));
            assert_eq!(
                super::Rd::new(&bytes[..bytes.len() - 1]).table_count(2, row),
                None
            );
            assert_eq!(super::Rd::new(&bytes).table_count(1, row), None);
            bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
            assert_eq!(super::Rd::new(&bytes).table_count(usize::MAX, row), None);
        }
    }

    use super::*;

    #[test]
    fn restore_fixed_record_tables_accept_exact_fit_not_truncated() {
        let obj = words(&[1, OBJ_EVENT, 0, 0, 0, 0]);
        let mut over = false;
        let bodies = BTreeMap::new();
        assert!(objects_from_blob(&obj, &bodies, 0, &mut over).is_some());
        assert!(objects_from_blob(&obj[..obj.len() - 1], &bodies, 0, &mut over).is_none());
        assert!(!over);
        let z = zombies_blob(&[(0, 17, 0)]);
        assert_eq!(zombies_from_blob(&z, 1).unwrap(), [(0, 17, 0)]);
        assert!(zombies_from_blob(&z[..z.len() - 1], 1).is_none());
    }

    #[test]
    fn inline_orphan_distinguishes_quota_from_truncated_input() {
        let mut wire = words(&[2]);
        for _ in 0..2 {
            wire.extend(words(&[OBJ_ORPHAN, 0o600, 0, 0, 1]));
            wire.push(7);
        }
        let bodies = BTreeMap::new();
        let mut over = false;
        assert!(objects_from_blob(&wire, &bodies, 2, &mut over).is_some());
        assert!(!over);
        assert!(objects_from_blob(&wire, &bodies, 1, &mut over).is_none());
        assert!(over);
        over = false;
        wire.pop();
        assert!(objects_from_blob(&wire, &bodies, 1, &mut over).is_none());
        assert!(!over);
    }

    /// Hostile post-seal blobs: every per-blob parser of the import path
    /// (registers, state, objects, orphan pages, shm, zombies) returns
    /// `None` or a bounded value on arbitrary bytes and never panics, with
    /// mostly-small words so the parsers get past their headers.
    #[test]
    fn fuzz_import_blob_parsers_never_panic() {
        let mut x: u64 = 0x5eed_1234_abcd_0001;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut img = SnapImage::default();
        let pg = [7u8; crate::snapshot_image::PAGE];
        let d = crate::cas::CasDigest::image_key(&pg);
        img.bodies.insert(d, pg.to_vec());
        for iter in 0..20_000 {
            let len = (next() % 600) as usize;
            let mut b = alloc::vec![0u8; len];
            for w in b.chunks_mut(8) {
                let v = match next() % 4 {
                    0 => next(),
                    1 => next() % 4,
                    2 => d.0[(next() % 4) as usize],
                    _ => 1,
                };
                let n = w.len();
                w.copy_from_slice(&v.to_le_bytes()[..n]);
            }
            let _ = regs_from_blob(&b, iter % 2 == 0);
            let mut over = false;
            let _ = objects_from_blob(&b, &img.bodies, (next() % 100_000) as usize, &mut over);
            let _ = orphan_from_pages(&b, (next() % 20_000) as usize, &img.bodies);
            let _ = shm_from_blob(&b, &img);
            let _ = zombies_from_blob(&b, (next() % 8) as usize);
        }
    }

    /// Image body tables dedup only onto identical bytes.
    #[test]
    fn image_body_dedup_never_aliases_distinct_pages() {
        let mut bodies = BTreeMap::new();
        let d = crate::cas::CasDigest([1, 2, 3, 4]);
        assert!(crate::snapshot_image::put_body(&mut bodies, d, b"page-a"));
        assert!(crate::snapshot_image::put_body(&mut bodies, d, b"page-a"));
        assert!(!crate::snapshot_image::put_body(&mut bodies, d, b"page-b"));
        assert_eq!(bodies[&d], b"page-a");
    }

    /// The shm blob decoder accepts a well-formed table and rejects every
    /// forgery: unknown bodies, unsorted pages, unaligned or out-of-VMA
    /// ranges, dangling object/file ids, bad prot, trailing bytes.
    #[test]
    fn shm_blob_decodes_and_rejects_forgeries() {
        let mut img = SnapImage::default();
        let pg = [9u8; crate::snapshot_image::PAGE];
        let d = crate::cas::CasDigest::image_key(&pg);
        img.bodies.insert(d, pg.to_vec());
        img.files.push((String::from("/f"), d));
        img.procs.push(ProcImage {
            parent: None,
            vpid: 1,
            blobs: Vec::new(),
            vmas: alloc::vec![crate::snapshot_image::VmaRecord {
                start: 0x10000,
                end: 0x14000,
                flags: PROT_RW,
                file: None,
            }],
            pages: Vec::new(),
        });
        let dw = d.0;
        let blob = |pages: &[[u64; 5]], maps: &[[u64; 7]], tail: bool| {
            let mut b = words(&[1, pages.len() as u64]);
            for p in pages {
                b.extend(words(p));
            }
            b.extend(words(&[maps.len() as u64]));
            for m in maps {
                b.extend(words(m));
            }
            if tail {
                b.push(0);
            }
            b
        };
        let good_pages = [
            [0, dw[0], dw[1], dw[2], dw[3]],
            [3, dw[0], dw[1], dw[2], dw[3]],
        ];
        let anon = [0, 0x10000, 0x12000, PROT_RW, SHM_ANON, 0, 0];
        let file = [0, 0x12000, 0x14000, PROT_RW, SHM_FILE, 0, 0x1000];
        let (objs, maps) = shm_from_blob(&blob(&good_pages, &[anon, file], false), &img).unwrap();
        assert_eq!(objs[0].len(), 2);
        assert_eq!(maps.len(), 2);
        assert_eq!(
            (maps[1].kind, maps[1].x, maps[1].file_off),
            (SHM_FILE, 0, 0x1000)
        );
        let bad_digest = [[0, dw[0] ^ 1, dw[1], dw[2], dw[3]]];
        let unsorted = [good_pages[1], good_pages[0]];
        let forged: [&[u8]; 9] = [
            &blob(&bad_digest, &[anon], false),
            &blob(&unsorted, &[anon], false),
            &blob(
                &good_pages,
                &[[0, 0x10001, 0x12000, PROT_RW, SHM_ANON, 0, 0]],
                false,
            ),
            &blob(
                &good_pages,
                &[[0, 0x10000, 0x15000, PROT_RW, SHM_ANON, 0, 0]],
                false,
            ),
            &blob(
                &good_pages,
                &[[0, 0x10000, 0x12000, PROT_RW, SHM_ANON, 1, 0]],
                false,
            ),
            &blob(
                &good_pages,
                &[[0, 0x10000, 0x12000, PROT_RW, SHM_FILE, 1, 0]],
                false,
            ),
            &blob(
                &good_pages,
                &[[1, 0x10000, 0x12000, PROT_RW, SHM_ANON, 0, 0]],
                false,
            ),
            &blob(
                &good_pages,
                &[[0, 0x10000, 0x12000, 4, SHM_ANON, 0, 0]],
                false,
            ),
            &blob(&good_pages, &[anon], true),
        ];
        for (i, b) in forged.iter().enumerate() {
            assert!(shm_from_blob(b, &img).is_none(), "forgery {i} accepted");
        }
        assert!(shm_from_blob(&blob(&good_pages, &[], false), &img).is_none());
    }

    #[test]
    fn carve_splits_and_keeps_file_offsets() {
        let v = |s: u64, e: u64, off: u64, file: bool| Vma {
            start: s,
            end: e,
            flags: PageFlags::USER_RW,
            file_data: file.then(|| Arc::new(FileData::new())),
            file_off: off,
            file_path: None,
            shared: false,
            shm: None,
        };
        let mut vmas: crate::linux_abi::vma_list::VmaList<Vma> =
            [v(0x1000, 0x5000, 0, false), v(0x8000, 0xa000, 0x3000, true)]
                .into_iter()
                .collect();
        vmas.carve(0x2000, 0x3000);
        vmas.carve(0x9000, 0xa000);
        let got: Vec<(u64, u64, u64)> = vmas.iter().map(|v| (v.start, v.end, v.file_off)).collect();
        assert_eq!(
            got,
            [
                (0x1000, 0x2000, 0),
                (0x3000, 0x5000, 0),
                (0x8000, 0x9000, 0x3000)
            ]
        );
        vmas.carve(0x8000, 0x8000 + 0x800);
        assert_eq!(
            vmas.last().map(|v| (v.start, v.file_off)),
            Some((0x8800, 0x3800))
        );
    }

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
        let r = regs_from_blob(&b, false).expect("valid");
        assert_eq!(
            (r.rcx, r.rsp, r.fs_base),
            (0x40_1000, 0x7fff_0000, 0x50_0000)
        );
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            regs_from_blob(&b, false)
        };
        assert!(set(7, 0xffff_8000_0000_0000).is_none()); // kernel RIP
        assert!(set(7, 0x0000_8000_0000_0000).is_none()); // noncanonical RIP
        assert!(set(15, 0xffff_ffff_ffff_f000).is_none()); // kernel RSP
        assert!(set(16, 0xffff_8000_0000_0000).is_none()); // kernel FS.base
        assert!(set(19, 2).is_none()); // iret flag
        assert!(set(20, 0xffff_8000_0000_0000).is_none()); // kernel GS.base
        assert!(set(20, 0x0000_8000_0000_0000).is_none()); // noncanonical GS
        assert_eq!(set(20, 0x60_0000).unwrap().gs_base, 0x60_0000);
        // A v2 (pre-GS) blob: 20 words, GS.base decodes as 0.
        let mut v2 = b[..REG_WORDS_V2 * 8].to_vec();
        v2.extend_from_slice(&b[REG_WORDS * 8..]);
        let r2 = regs_from_blob(&v2, true).expect("v2 decodes");
        assert_eq!((r2.rcx, r2.fs_base, r2.gs_base), (0x40_1000, 0x50_0000, 0));
        assert!(regs_from_blob(&v2, false).is_none());
        assert!(regs_from_blob(&b, true).is_none());
        // IOPL 3, NT, VM, IF clear: sanitized, never trusted.
        let r = set(6, 0x3000 | 0x4000 | 0x2_0000).unwrap();
        assert_eq!(
            r.r11,
            privilege::sanitize_user_rflags(0x3000 | 0x4000 | 0x2_0000)
        );
        assert_eq!(r.r11 & 0x3000, 0);
        assert!(regs_from_blob(&b[..b.len() - 1], false).is_none());
        // MXCSR reserved bits would #GP in XRSTOR.
        let mut m = b.clone();
        m[REG_WORDS * 8 + 24..REG_WORDS * 8 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(regs_from_blob(&m, false).is_none());
    }

    #[test]
    fn state_rejects_kernel_handlers_and_future_clock() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        p.sigact.get_mut(11).handler = 0x40_2000;
        p.mono_lag = 5;
        let full = state_blob(&p, 1_000); // view 995, BOOTTIME 1_000
        let b = full[..full.len() - 16].to_vec(); // legacy record
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        assert!(apply_state(&mut q, &b, 10_000).is_some());
        assert_eq!(q.sigact.get(11).handler, 0x40_2000);
        assert_eq!(q.task.pgid, q.vpid); // legacy record, own group
        p.task.pgid = 17;
        let grouped = state_blob(&p, 1_000);
        assert!(apply_state(&mut q, &grouped, 10_000).is_some());
        assert_eq!(q.task.pgid, 17);
        let pgid_only = &grouped[..grouped.len() - 8];
        assert!(apply_state(&mut q, pgid_only, 10_000).is_some());
        assert_eq!(q.task.pgid, 17);
        let mut bad = grouped.clone();
        bad[b.len()..b.len() + 8].copy_from_slice(&0u64.to_le_bytes());
        assert!(apply_state(&mut q, &bad, 10_000).is_none());
        let mut bad = grouped.clone();
        bad[b.len() + 8..].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(apply_state(&mut q, &bad, 10_000).is_none()); // BOOTTIME beyond timespec
                                                              // The source's BOOTTIME (frozen 1_000 with boot_lag -500 = 1_500)
                                                              // carries over: a younger host (clock 4) resumes BOOTTIME at 1_500,
                                                              // not at MONOTONIC (995) or the host clock.
        p.boot_lag = 500u64.wrapping_neg();
        let booted = state_blob(&p, 1_000);
        assert!(apply_state(&mut q, &booted, 4).is_some());
        assert_eq!(crate::clock_resync::guest_boot(4, q.boot_lag), 1_500);
        assert_eq!(crate::clock_resync::guest_boot(9, q.boot_lag), 1_505);
        // An older host already past the source keeps the host clock.
        assert!(apply_state(&mut q, &booted, 10_000).is_some());
        assert_eq!(q.boot_lag, 0);
        assert_eq!(10_000u64.wrapping_sub(q.mono_lag), 995);
        // A younger boot (clock behind the view): MONOTONIC still resumes at 995.
        assert!(apply_state(&mut q, &b, 4).is_some());
        assert_eq!(4u64.wrapping_sub(q.mono_lag), 995);
        assert_eq!(9u64.wrapping_sub(q.mono_lag), 1_000);
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            let mut q = ProcessContext::new(8, CowVfs::new(0));
            apply_state(&mut q, &b, 10)
        };
        assert!(set(2, u64::MAX).is_none()); // view beyond any timespec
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
            owner_turn: false,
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
        let b = threads_blob(&p, 1_000).unwrap();
        // MAX encodes None, not a finite wait of MAX ns. Neither deadline
        // field may round-trip that finite value into an unlimited wait.
        p.runnable[0].wait_deadline = Some(u64::MAX);
        assert_eq!(threads_blob(&p, 0), Err(-EOVERFLOW));
        p.runnable[0].wait_deadline = None;
        p.futex_parked[0].1 = Some(u64::MAX);
        assert_eq!(threads_blob(&p, 0), Err(-EOVERFLOW));
        let edge = threads_blob(&p, 1).unwrap();
        let mut edge_proc = ProcessContext::new(8, CowVfs::new(0));
        edge_proc.vpid = 7;
        apply_threads(&mut edge_proc, &edge, 0, false).unwrap();
        assert_eq!(edge_proc.runnable[0].wait_deadline, None);
        assert_eq!(edge_proc.futex_parked[0].1, Some(u64::MAX - 1));
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        q.vpid = 7;
        apply_threads(&mut q, &b, 50_000, false).expect("valid");
        assert_eq!(q.active_tid, 9);
        assert_eq!(q.runnable[0].tid, 11);
        assert_eq!(q.runnable[0].wait_deadline, Some(50_500)); // rebased
        assert_eq!(q.runnable[0].sig_blocked & (1 << 8), 0); // SIGKILL
        assert_eq!(q.futex_parked[0].0, 0x60_1000);
        assert_eq!(q.futex_parked[0].1, Some(51_000));
        assert!(q.threads.threads.contains_key(&12));
        let rec = 8 + thread_rec_len(false);
        let set = |i: usize, v: u64| {
            let mut b = b.clone();
            b[i..i + 8].copy_from_slice(&v.to_le_bytes());
            let mut q = ProcessContext::new(8, CowVfs::new(0));
            q.vpid = 7;
            apply_threads(&mut q, &b, 50_000, false)
        };
        assert!(set(rec, 11).is_none()); // duplicate tid
        assert!(set(8, 7).is_some()); // queued leader, sibling active
        assert!(set(rec, 7).is_some()); // parked leader instead
        assert!(set(8, 9).is_none()); // active sibling repeated
        let preflight = |active: u64, first: u64, second: u64| {
            let mut ids = BTreeMap::from([(7, ()), (17, ()), (21, ())]);
            let mut blob = b.clone();
            for (off, tid) in [(0, active), (8, first), (rec, second)] {
                blob[off..off + 8].copy_from_slice(&tid.to_le_bytes());
            }
            reserve_thread_ids(&mut ids, 7, &blob, false)
        };
        assert!(preflight(9, 7, 12).is_some());
        assert!(preflight(9, 7, 7).is_none());
        assert!(preflight(7, 7, 12).is_none());
        assert!(preflight(9, 11, 11).is_none());
        assert!(preflight(9, 17, 12).is_none()); // another group leader
        assert!(preflight(21, 7, 12).is_none()); // reserved zombie
        assert!(preflight(9, 7, i32::MAX as u64 + 1).is_none());
        assert!(set(rec + 16, 0xffff_8000_0000_0000).is_none()); // kernel futex
        assert!(set(rec + 16, 0x60_1001).is_none()); // misaligned futex
        assert!(set(8 + 7 * 8, 0xffff_8000_0000_0000).is_none()); // clear_tid
        assert!(set(8 + 8, 2).is_none()); // kind
        assert!(set(8 + (THREAD_WORDS + 7) * 8, 0xffff_8000_0000_0000).is_none()); // RIP
        assert!(set(0, 0).is_none()); // active tid
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        assert!(apply_threads(&mut q, &b[..b.len() - 1], 0, false).is_none());
    }

    /// Objects + their bodies as an image carries them, parsed back with
    /// an unlimited orphan budget.
    fn objs_roundtrip(objs: ObjOut) -> Vec<Obj> {
        let (ob, bodies) = objs.finish_with_bodies();
        objects_from_blob(&ob, &bodies, usize::MAX, &mut false).expect("valid")
    }

    #[test]
    fn restored_workspace_supplies_named_fds_and_mapped_files_only_to_the_clone() {
        let path = "/tmp/tracked";
        let mut caller = CowVfs::new(4096);
        caller.write_file("/", path, b"base").unwrap();
        caller.seal_portable_base().unwrap();
        let mut source = ProcessContext::new(7, caller.fork());
        source.vfs.write_file("/", path, b"frozen").unwrap();
        let fd = source.open_path(path, 2).unwrap();
        let snap = source.vfs.snapshot();
        let frozen_file = source.vfs.read_file("/", path).unwrap();
        let mut objects = ObjOut::default();
        let fds = fds_blob(&source, &mut objects, Some(&snap)).unwrap();
        let mut img = SnapImage {
            workspace: Some(snap.encode_portable_delta().unwrap()),
            ..Default::default()
        };
        img.file_index(path, frozen_file.digest());
        let key = SealKey::from_bytes([11; 32]);
        let sealed = snapshot_seal::seal(&key, 42, &img.encode());
        let body = snapshot_seal::open(&key, 42, &sealed).unwrap();
        let mut img = SnapImage::decode(body).unwrap();
        let (private, files) = restore_workspace(&mut caller, &img).unwrap();
        assert_eq!(files[0].to_vec(), b"frozen");
        assert!(!private.same_ns(&caller));
        let mut restored = ProcessContext::new(9, private);
        apply_fds(&mut restored, &fds, &objs_roundtrip(objects)).unwrap();
        let Some(FdEntry::File { path: handle, .. }) = &restored.fds[fd] else {
            panic!("file fd")
        };
        assert_eq!(
            restored.vfs.read_file("/", handle).unwrap().to_vec(),
            b"frozen"
        );
        assert_eq!(caller.read_file("/", path).unwrap().to_vec(), b"base");
        // Late failure validating a file digest must discard the replay.
        img.files[0].1 = caller.read_file("/", path).unwrap().digest();
        assert!(matches!(restore_workspace(&mut caller, &img), Err(e) if e == -EINVAL));
        assert_eq!(caller.read_file("/", path).unwrap().to_vec(), b"base");
        // Legacy images still resolve against the current caller's namespace.
        img.workspace = None;
        caller.write_file("/", path, b"live").unwrap();
        img.files[0].1 = caller.read_file("/", path).unwrap().digest();
        assert_eq!(
            restore_workspace(&mut caller, &img).unwrap().1[0].to_vec(),
            b"live"
        );
    }

    #[test]
    fn orphan_fds_export_as_page_bodies_any_size() {
        let mut p = ProcessContext::new(7, CowVfs::new(256 << 20));
        p.vfs.write_file("/", "/tmp/o", b"frozen").unwrap();
        let fd = p.open_path("/tmp/o", 2).unwrap();
        p.vfs.unlink("/", "/tmp/o").unwrap();
        let snap = p.vfs.snapshot();
        let mut objs = ObjOut::default();
        let b = fds_blob(&p, &mut objs, Some(&snap)).expect("orphan exports");
        let o = objs_roundtrip(objs);
        let mut q = ProcessContext::new(9, CowVfs::new(4096));
        apply_fds(&mut q, &b, &o).expect("imports");
        let Some(FdEntry::File { path, .. }) = &q.fds[fd] else {
            panic!("file fd")
        };
        assert_eq!(q.vfs.read_file("/", path).unwrap().to_vec(), b"frozen");
        assert_eq!(q.fd_name(path), (String::from("/tmp/o"), true));
        assert_eq!(q.vfs.usage().bytes, 6);
        // Over the importer's delta quota: refused, nothing charged.
        let mut tiny = ProcessContext::new(10, CowVfs::new(4));
        assert!(apply_fds(&mut tiny, &b, &o).is_none());
        assert_eq!(tiny.vfs.usage().bytes, 0);

        // A 100 MiB orphan (a page pattern, a hole, a partial last page)
        // round-trips byte-exact as deduplicated page bodies.
        const N: usize = 100 << 20;
        let mut big = alloc::vec![0u8; N + 123];
        for (i, pg) in big.chunks_mut(4096).enumerate() {
            if !(1000..2000).contains(&i) {
                pg.fill((i % 251) as u8 | 1);
            }
        }
        p.vfs.write_file("/", "/tmp/big", &big).unwrap();
        let bfd = p.open_path("/tmp/big", 2).unwrap();
        p.vfs.unlink("/", "/tmp/big").unwrap();
        let snap = p.vfs.snapshot();
        let mut objs = ObjOut::default();
        let b = fds_blob(&p, &mut objs, Some(&snap)).expect("big orphan exports");
        let (ob, bodies) = objs.finish_with_bodies();
        assert!(ob.len() < (1 << 20), "table, not payload: {}", ob.len());
        assert!(bodies.len() <= 130, "pages deduplicated: {}", bodies.len());
        // The importer's free quota bounds it before anything is allocated.
        let mut oq = false;
        assert!(objects_from_blob(&ob, &bodies, N, &mut oq).is_none() && oq);
        let o = objects_from_blob(&ob, &bodies, usize::MAX, &mut false).expect("valid");
        let mut q = ProcessContext::new(11, CowVfs::new(256 << 20));
        apply_fds(&mut q, &b, &o).expect("imports");
        let Some(FdEntry::File { path, .. }) = &q.fds[bfd] else {
            panic!("file fd")
        };
        assert!(*q.vfs.read_file("/", path).unwrap() == big[..]);
        assert_eq!(q.vfs.usage().bytes, N + 123 + 6);
        // A forged table: unknown digest, wrong entry count.
        let mut bad = bodies.clone();
        bad.pop_first();
        assert!(objects_from_blob(&ob, &bad, usize::MAX, &mut false).is_none());
    }

    #[test]
    fn shared_file_descriptions_survive_export_import() {
        // Parent and forked child share one OFD (plus a dup in the child).
        let mut p = ProcessContext::new(7, CowVfs::new(4096));
        let a = p.open_path("/tmp/s", O_CREAT | 2 | O_APPEND_FLAG).unwrap();
        p.set_fd_offset(a, 5);
        let mut c = ProcessContext::new(8, p.vfs.share());
        c.inherit_fds(&p, false).unwrap();
        let d = c.sys_dup(a) as usize;
        let solo = p.open_path("/tmp/s", 0).unwrap();
        let mut objs = ObjOut::default();
        let bp = fds_blob(&p, &mut objs, None).expect("exportable");
        let bc = fds_blob(&c, &mut objs, None).expect("exportable");
        let o = objs_roundtrip(objs);
        let mut qp = ProcessContext::new(9, CowVfs::new(4096));
        let mut qc = ProcessContext::new(10, CowVfs::new(4096));
        apply_fds(&mut qp, &bp, &o).expect("valid");
        apply_fds(&mut qc, &bc, &o).expect("valid");
        let off = |q: &ProcessContext, fd: usize| match &q.fds[fd] {
            Some(FdEntry::File { offset, .. }) => offset.clone(),
            _ => panic!("file fd"),
        };
        let (x, y, z) = (off(&qp, a), off(&qc, a), off(&qc, d));
        assert!(Arc::ptr_eq(&x.0, &y.0) && Arc::ptr_eq(&y.0, &z.0));
        assert_eq!((x.get(), x.append(), x.acc_raw()), (5, true, 3));
        y.set(9);
        assert_eq!(z.get(), 9, "parent and child still share the offset");
        // Unshared fds stay private and keep the legacy encoding.
        assert!(!Arc::ptr_eq(&off(&qp, solo).0, &x.0));
        assert_eq!(off(&qp, solo).acc_raw(), 1);
        // A pre-OFD image: FD_FILE with flag word 1 (writable) decodes with
        // offset, no O_APPEND and unknown access mode.
        let mut old = Vec::new();
        put_bytes(&mut old, b"/");
        old.extend(words(&[1, 3, 0, FD_FILE, 7, 1]));
        put_bytes(&mut old, b"/tmp/s");
        let mut q = ProcessContext::new(11, CowVfs::new(4096));
        apply_fds(&mut q, &old, &[]).expect("old image decodes");
        let ol = off(&q, 3);
        assert_eq!((ol.get(), ol.append(), ol.acc_raw()), (7, false, 0));
        // Forgeries: bad flag words, OFD kind pointing at a non-file object
        // or out of range.
        for (kind, x, y) in [
            (FD_FILE, 0, 1 << 5),
            (FD_FILE, 0, 5 << 2),
            (FD_FILE_OFD, 99, 0),
            (FD_FILE_OFD, 0, 2),
        ] {
            let mut f = Vec::new();
            put_bytes(&mut f, b"/");
            f.extend(words(&[1, 3, 0, kind, x, y]));
            put_bytes(&mut f, b"/tmp/s");
            let mut q = ProcessContext::new(12, CowVfs::new(4096));
            assert!(apply_fds(&mut q, &f, &o).is_none(), "{kind} {x} {y}");
        }
    }

    #[test]
    fn eventfd_edge_history_roundtrip() {
        let p = &mut ProcessContext::new(7, CowVfs::new(0));
        let ep = p.sys_epoll_create1(0) as usize;
        let fd = p.sys_eventfd2(3, 0) as usize;
        let Some(FdEntry::EventFd(ev)) = p.fds[fd].clone() else {
            panic!()
        };
        let Some(FdEntry::Epoll(set)) = &p.fds[ep] else {
            panic!()
        };
        set.lock().push(EpollItem {
            fd: fd as i32,
            events: 0x80002001,
            data: 42,
            event_identity: Some(ev.lock().identity.clone()),
            reported: 0,
            level: 0,
        });
        let wait = |p: &ProcessContext| {
            p.epoll_wait_into(ep, 1, |_, event| {
                assert_eq!(event[..4], 1u32.to_le_bytes());
                assert_eq!(event[4..], 42u64.to_le_bytes());
                Ok(())
            })
        };
        for (count, expected) in [(3, 1), (3, 0), (4, 1)] {
            ev.lock().count = count;
            let mut o = ObjOut::default();
            let f = fds_blob(p, &mut o, None).unwrap();
            let objs = objects_from_blob(&o.finish(), &Default::default(), 0, &mut false).unwrap();
            let mut q = ProcessContext::new(8, CowVfs::new(0));
            apply_fds(&mut q, &f, &objs).unwrap();
            let Some(FdEntry::EventFd(copy)) = &q.fds[fd] else {
                panic!()
            };
            assert_eq!(copy.lock().count, count);
            assert_eq!(wait(p), expected);
            assert_eq!(wait(&q), expected);
            assert_eq!(wait(&q), 0);
            copy.lock().count = 0;
            q.epoll_rearm(fd as i32);
            copy.lock().count = 1;
            assert_eq!(wait(&q), 1);
            assert_eq!(wait(&q), 0);
        }
    }

    #[test]
    fn epoll_roundtrip_and_refusal() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        let ep = p.sys_epoll_create1(0) as usize;
        let alias = p.sys_dup(ep) as usize;
        let target = p.sys_eventfd2(0, 0) as usize;
        let dup = p.sys_dup(target) as usize;
        let Some(FdEntry::EventFd(ev)) = p.fds[target].clone() else {
            panic!()
        };
        let Some(FdEntry::Epoll(set)) = p.fds[ep].clone() else {
            panic!()
        };
        for (fd, events, data) in [(target, 1, u64::MAX), (dup, 0x80000001, 123)] {
            set.lock().push(EpollItem {
                fd: fd as i32,
                events,
                data,
                event_identity: Some(ev.lock().identity.clone()),
                reported: 0,
                level: 0,
            });
        }
        let mut o = ObjOut::default();
        let f = fds_blob(&p, &mut o, None).unwrap();
        let ob = o.finish();
        let decode = |b: &[u8]| objects_from_blob(b, &Default::default(), 0, &mut false);
        let objs = decode(&ob).unwrap();
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        apply_fds(&mut q, &f, &objs).unwrap();
        let (
            Some(FdEntry::Epoll(a)),
            Some(FdEntry::Epoll(b)),
            Some(FdEntry::EventFd(x)),
            Some(FdEntry::EventFd(y)),
        ) = (&q.fds[ep], &q.fds[alias], &q.fds[target], &q.fds[dup])
        else {
            panic!()
        };
        assert!(Arc::ptr_eq(a, b) && Arc::ptr_eq(x, y));
        assert_eq!(
            a.lock()
                .iter()
                .map(|i| (i.fd, i.events, i.data))
                .collect::<Vec<_>>(),
            [(target as i32, 1, u64::MAX), (dup as i32, 0x80000001, 123)]
        );
        // Object count, event record, epoll header, registration count, then rows.
        let row = 8 * (1 + 5 + 5 + 1);
        // Version zero had four words per registration and only quiescent
        // targets. It must not be reinterpreted as carrying edge history.
        let mut legacy = ob[..row].to_vec();
        legacy[7 * 8..8 * 8].copy_from_slice(&0u64.to_le_bytes());
        legacy[10 * 8..11 * 8].copy_from_slice(&72u64.to_le_bytes());
        for item in ob[row..].chunks_exact(48) {
            legacy.extend_from_slice(&item[..32]);
        }
        assert!(decode(&legacy).is_some());
        legacy[16..24].copy_from_slice(&1u64.to_le_bytes());
        assert!(decode(&legacy).is_none());
        for (offset, value) in [
            (7 * 8, 2),
            (row - 8, 65),
            (row + 8, 1),
            (row + 16, 2),
            (row + 48, target as u64),
            (row + 32, 1),
            (row + 48 + 40, u64::MAX),
            (row + 48 + 32, 1),
        ] {
            let mut bad = ob.clone();
            bad[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            assert!(decode(&bad).is_none());
        }
        let mut bad = ob.clone();
        bad[row..row + 8].copy_from_slice(&(ep as u64).to_le_bytes());
        assert!(apply_fds(&mut q, &f, &decode(&bad).unwrap()).is_none());
        for (events, reported, level, count) in [
            (2, 0, 0, 0),
            (1, 1, 0, 0),
            (1, 0, 1, 0),
            (0x40000001, 0, 0, 1),
        ] {
            {
                let mut l = set.lock();
                l[0].events = events;
                l[0].reported = reported;
                l[0].level = level;
            }
            ev.lock().count = count;
            assert!(fds_blob(&p, &mut ObjOut::default(), None).is_err());
        }
        ev.lock().count = 0;
        let other = p.sys_eventfd2(0, 0) as usize;
        p.sys_dup2(other, target);
        assert!(fds_blob(&p, &mut ObjOut::default(), None).is_err());
    }

    #[test]
    fn watched_pair_keeps_alias_queue_edge_and_half_close() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        let (a, b) = p.local_pair_kind(true, true, true).unwrap();
        let alias = p.sys_dup(a) as usize;
        let ep = p.sys_epoll_create1(0) as usize;
        let Some(FdEntry::Epoll(set)) = &p.fds[ep] else {
            panic!()
        };
        let Some(FdEntry::Local(peer)) = &p.fds[b] else {
            panic!()
        };
        peer.send_rights(b"queued", Vec::new()).unwrap();
        peer.link
            .lock()
            .tx_eof
            .store(true, core::sync::atomic::Ordering::Release);
        set.lock().push(EpollItem {
            fd: a as i32,
            events: 0x80002001,
            data: 42,
            event_identity: watch_identity(p.fds[a].as_ref().unwrap()),
            reported: 1,
            level: 1,
        });
        let mut frozen = capture(&p, 0, inet_sys::new_namespace());
        ProcessContext::detach_snapshot_fds(&mut [&mut frozen], true);
        let mut o = ObjOut::default();
        let wire = fds_blob(&frozen, &mut o, None).unwrap();
        let mut q = ProcessContext::new(8, CowVfs::new(0));
        apply_fds(&mut q, &wire, &objs_roundtrip(o)).unwrap();
        assert!(same_description(
            q.fds[a].as_ref().unwrap(),
            q.fds[alias].as_ref().unwrap()
        ));
        let Some(FdEntry::Local(x)) = &q.fds[a] else {
            panic!()
        };
        assert_eq!(x.inbox.lock()[0].data, b"queued");
        assert!(x.eof());
        let Some(FdEntry::Local(y)) = &q.fds[b] else {
            panic!()
        };
        assert!(Arc::ptr_eq(&x.link.lock().rx_eof, &y.link.lock().tx_eof));
        let Some(FdEntry::Epoll(set)) = q.fds[ep].clone() else {
            panic!()
        };
        {
            let l = set.lock();
            assert_eq!((l[0].reported, l[0].level), (1, 1));
        }
        q.sys_dup2(b, a);
        assert_eq!(q.watched_slot(&set.lock()[0]), Some(alias as i32));
        assert!(fds_blob(&q, &mut ObjOut::default(), None).is_err());
        let _external = p.fds[a].clone().unwrap();
        let mut foreign = capture(&p, 0, inet_sys::new_namespace());
        ProcessContext::detach_snapshot_fds(&mut [&mut foreign], true);
        assert!(fds_blob(&foreign, &mut ObjOut::default(), None).is_err());
    }
    #[test]
    fn pair_queue_rejects_capabilities_and_malformed_records() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        let (a, _) = p.local_pair(false).unwrap();
        let Some(FdEntry::Local(end)) = &p.fds[a] else {
            panic!()
        };
        end.inbox
            .lock()
            .push_back(Packet::new(b"x".to_vec(), Some(b"source".to_vec())));
        assert!(fds_blob(&p, &mut ObjOut::default(), None).is_err());
        {
            let mut q = end.inbox.lock();
            q[0].from = None;
            q[0].rights.push(FdEntry::ConsoleOut);
        }
        assert!(fds_blob(&p, &mut ObjOut::default(), None).is_err());
        end.inbox.lock().clear();
        let mut o = ObjOut::default();
        fds_blob(&p, &mut o, None).unwrap();
        let wire = o.finish();
        for (index, invalid) in [(2, 32u64), (3, 1), (4, 1), (5, u64::MAX), (6, 17), (7, 1)] {
            let mut forged = wire.clone();
            forged[index * 8..index * 8 + 8].copy_from_slice(&invalid.to_le_bytes());
            assert!(objects_from_blob(&forged, &Default::default(), 0, &mut false).is_none());
        }
    }

    #[test]
    fn foreign_local_watch_is_cut_and_not_rebound_by_fd_number() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        let (watched, peer) = p.local_pair_kind(false, true, true).unwrap();
        let Some(FdEntry::Local(foreign)) = p.fds.take(peer) else {
            panic!("peer must stay alive outside the frozen table")
        };
        let ep = p.sys_epoll_create1(0) as usize;
        let Some(FdEntry::Epoll(set)) = p.fds[ep].clone() else {
            panic!()
        };
        set.lock().push(EpollItem {
            fd: watched as i32,
            events: 0x80002001,
            data: 7,
            event_identity: None,
            reported: 0,
            level: 0,
        });
        assert!(foreign.peer().upgrade().is_some());
        ProcessContext::detach_snapshot_fds(&mut [&mut p], true);
        let Some(FdEntry::Local(cut)) = &p.fds[watched] else {
            panic!()
        };
        assert!(cut.peer().upgrade().is_none());
        assert!(matches!(
            fds_blob(&p, &mut ObjOut::default(), None),
            Err(-22)
        ));
        // Missing and out-of-range target slots must not resolve a peer either.
        for bad in [-1, MAX_FDS as i32] {
            set.lock()[0].fd = bad;
            assert!(matches!(
                fds_blob(&p, &mut ObjOut::default(), None),
                Err(-22)
            ));
        }
    }

    #[test]
    fn fds_share_objects_and_reject_forgeries() {
        let mut p = ProcessContext::new(7, CowVfs::new(0));
        let (r, w) = p.create_pipe().expect("pipe");
        if let Some(FdEntry::PipeRead(pp)) = &p.fds[r] {
            pp.lock().data.extend(b"hi");
        }
        let mut objs = ObjOut::default();
        let b1 = fds_blob(&p, &mut objs, None).expect("exportable");
        let b2 = fds_blob(&p, &mut objs, None).expect("same objects");
        let ob = objs.finish();
        assert_eq!(word(&ob, 0), 1, "one pipe, numbered once");
        let o = objects_from_blob(&ob, &Default::default(), 0, &mut false).expect("valid");
        let mut q1 = ProcessContext::new(8, CowVfs::new(0));
        let mut q2 = ProcessContext::new(9, CowVfs::new(0));
        apply_fds(&mut q1, &b1, &o).expect("valid");
        apply_fds(&mut q2, &b2, &o).expect("valid");
        let (Some(FdEntry::PipeRead(x)), Some(FdEntry::PipeWrite(y))) = (&q1.fds[r], &q2.fds[w])
        else {
            panic!("pipe ends");
        };
        assert!(Arc::ptr_eq(x, y), "members share the pipe");
        assert_eq!(x.lock().writers, 2);
        assert_eq!(x.lock().data.len(), 2);
        assert_eq!(q1.cwd, p.cwd);
        // Forged: bad object kind, missing object, fd out of range, relative path.
        let mut bad = ob.clone();
        bad[8..16].copy_from_slice(&7u64.to_le_bytes());
        assert!(objects_from_blob(&bad, &Default::default(), 0, &mut false).is_none());
        assert!(apply_fds(&mut q1, &b1, &[]).is_none());
        let mut f = Vec::new();
        put_bytes(&mut f, b"/");
        f.extend(words(&[1, MAX_FDS as u64, 0, FD_CONSOLE, 0, 0]));
        f.extend(words(&[0]));
        assert!(apply_fds(&mut q1, &f, &o).is_none());
        let mut f = Vec::new();
        put_bytes(&mut f, b"/");
        f.extend(words(&[1, 3, 0, FD_FILE, 0, 0]));
        put_bytes(&mut f, b"etc/passwd");
        assert!(apply_fds(&mut q1, &f, &o).is_none());
        let mut f = Vec::new();
        put_bytes(&mut f, b"tmp");
        f.extend(words(&[0]));
        assert!(apply_fds(&mut q1, &f, &o).is_none());
        // Zombies: parent index inside the tree, valid pid.
        let z = zombies_blob(&[(1, 30, 7 << 8)]);
        assert_eq!(zombies_from_blob(&z, 2), Some(alloc::vec![(1, 30, 7 << 8)]));
        assert!(zombies_from_blob(&z, 1).is_none());
        assert!(zombies_from_blob(&zombies_blob(&[(0, 0, 0)]), 1).is_none());
    }
}

#[cfg(kani)]
mod kani_proofs;
