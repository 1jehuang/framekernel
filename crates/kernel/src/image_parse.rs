//! Index and quota arithmetic of the hostile snapshot-image blob parsers
//! (`live_snapshot::image_io`: objects, orphan page tables, zombies,
//! registers). Verus (`crates/kernel/verus/image_parse.rs`) proves, for
//! blobs and files of ANY length: the orphan page-table walk never indexes
//! past the table or a page body, visits every page of the file exactly
//! once and terminates; the orphan quota `budget` never underflows and the
//! bytes accepted over ANY object sequence never exceed the importer's
//! starting budget; zombie and flag words are accepted only in range.
//! The byte reads themselves go through the Verus `snapshot_reader`
//! contract (`Rd`) or `split_first`/`get`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Page size of image bodies (`snapshot_image::PAGE`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PG: usize = 4096;
/// Bytes after a present-page tag: a 32-byte body digest.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DIGEST_BYTES: usize = 32;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn page_len_spec(len: usize, off: usize) -> usize {
    if len - off < PG { (len - off) as usize } else { PG }
}

pub open spec fn take_spec(budget: usize, n: usize) -> Option<usize> {
    if n > budget { None } else { Some((budget - n) as usize) }
}

/// Budget after a sequence of orphan charges (refused charge stops import).
pub open spec fn budget_run(budget: usize, ns: Seq<usize>) -> Option<usize>
    decreases ns.len(),
{
    if ns.len() == 0 { Some(budget) } else {
        match budget_run(budget, ns.drop_last()) {
            Some(b) => take_spec(b, ns.last()),
            None => None,
        }
    }
}

pub open spec fn sum(ns: Seq<usize>) -> int
    decreases ns.len(),
{
    if ns.len() == 0 { 0 } else { sum(ns.drop_last()) + ns.last() }
}

/// An orphan sequence is refused exactly when its total exceeds the budget.
/// Exact fits succeed, including trailing zero-byte charges.
pub proof fn lemma_budget(budget: usize, ns: Seq<usize>)
    ensures match budget_run(budget, ns) {
        Some(b) => sum(ns) + b == budget && sum(ns) <= budget,
        None => sum(ns) > budget,
    },
    decreases ns.len(),
{
    if ns.len() > 0 { lemma_budget(budget, ns.drop_last()); }
}

/// The orphan page walk `off = 0, off += page_len(len, off)` while
/// `off < len` visits offsets `k * PG` and ends exactly at `len`.
pub open spec fn walk(len: usize, k: nat) -> int { if k * PG < len { (k * PG) as int } else { len as int } }

pub proof fn lemma_walk_step(len: usize, k: nat)
    requires (k * PG) < len,
    ensures (k * PG) + page_len_spec(len, (k * PG) as usize) == walk(len, k + 1),
{
    assert((k + 1) * PG == k * PG + PG) by (nonlinear_arith);
}

/// Object record kinds (`image_io::OBJ_*`) and shm mapping kinds.
pub open spec fn obj_kind_spec(k: u64, a: u64, b: u64, c: u64, empty: bool) -> Option<u64> {
    if k == OBJ_PIPE && c == 0 { Some(k) }
    else if k == OBJ_PAIR && a < 32 && b == 0 && c == 0 { Some(k) }
    else if k == OBJ_EPOLL && a <= 2 && b == 0 && c == 0 { Some(k) }
    else if k == OBJ_EVENT && empty && a < u64::MAX { Some(k) }
    else if k == OBJ_FILE && empty && c == 0 && b % 2 == 0 { Some(k) }
    else if k == OBJ_ORPHAN && a <= MAX_MODE && b == 0 && c == 0 { Some(k) }
    else if k == OBJ_ORPHAN_PAGES && a <= MAX_MODE && c == 0 { Some(k) }
    else { None }
}

/// Strictly increasing shm page indices, all <= MAX_SHM_INDEX.
pub open spec fn shm_sorted(s: Seq<u64>) -> bool {
    &&& forall|i: int, j: int| 0 <= i < j < s.len() ==> s[i] < s[j]
    &&& forall|i: int| 0 <= i < s.len() ==> s[i] <= MAX_SHM_INDEX
}

/// Pushing an index `shm_page_ok` accepted keeps the table sorted: an
/// accepted shm object of ANY size has distinct in-range page indices.
pub proof fn lemma_shm_push(s: Seq<u64>, i: u64)
    requires shm_sorted(s), shm_page_ok_spec(s.len() > 0, if s.len() > 0 { s.last() } else { 0 }, i),
    ensures shm_sorted(s.push(i)),
{
    assert forall|x: int, y: int| 0 <= x < y < s.push(i).len() implies s.push(i)[x] < s.push(i)[y] by {
        if y == s.len() && x < s.len() - 1 { assert(s[x] < s[s.len() - 1]); }
    }
}

pub open spec fn shm_page_ok_spec(has_prev: bool, prev: u64, i: u64) -> bool {
    i <= MAX_SHM_INDEX && (!has_prev || prev < i)
}

pub open spec fn shm_map_spec(start: u64, end: u64, file_off: u64, prot: u64, kind: u64, x: u64, nobjs: usize, nfiles: usize) -> bool {
    &&& start % (PG as u64) == 0 && end % (PG as u64) == 0 && file_off % (PG as u64) == 0
    &&& start < end
    &&& prot <= PROT_NONE
    &&& file_off <= MAX_SHM_FILE_OFF
    &&& (kind == SHM_ANON && x < nobjs as u64 || kind == SHM_FILE && x < nfiles as u64)
}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_PIPE: u64 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_EVENT: u64 = 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_FILE: u64 = 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_ORPHAN: u64 = 3;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_ORPHAN_PAGES: u64 = 4;
/// Ordered, bounded eventfd interest list.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_EPOLL: u64 = 5;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const OBJ_PAIR: u64 = 6;
/// Largest file mode bits an orphan may carry (`0o7777`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_MODE: u64 = 0o7777;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SHM_ANON: u64 = 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SHM_FILE: u64 = 1;
/// `snapshot_image::PROT_NONE`: the largest prot code.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PROT_NONE: u64 = 3;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_SHM_INDEX: u64 = 1 << 40;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_SHM_FILE_OFF: u64 = 1 << 52;

/// Object record header `(k, a, b, c)` with `empty` inline data: the
/// object kind if the header is one the importer accepts (pipe: c == 0;
/// eventfd: no data, count below u64::MAX; file: no data, c == 0, even
/// flags; orphan: mode <= 0o7777, b == 0, c == 0; orphan pages: mode <=
/// 0o7777, c == 0), else `None`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == obj_kind_spec(k, a, b, c, empty),
        match r { Some(kk) => kk == k && kk <= OBJ_PAIR, None => true },
))]
pub const fn obj_kind(k: u64, a: u64, b: u64, c: u64, empty: bool) -> Option<u64> {
    let ok = match k {
        OBJ_PIPE => c == 0,
        OBJ_PAIR => a < 32 && b == 0 && c == 0,
        OBJ_EPOLL => a <= 2 && b == 0 && c == 0,
        OBJ_EVENT => empty && a < u64::MAX,
        OBJ_FILE => empty && c == 0 && b % 2 == 0,
        OBJ_ORPHAN => a <= MAX_MODE && b == 0 && c == 0,
        OBJ_ORPHAN_PAGES => a <= MAX_MODE && c == 0,
        _ => false,
    };
    if ok { Some(k) } else { None }
}

/// File object flags word: append bit 1, access mode in bits 2..5 (<= 4),
/// offset a non-negative `i64`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (flags < 32 && flags / 4 <= 4 && off <= 0x7fff_ffff_ffff_ffff),
))]
pub const fn file_off_ok(off: u64, flags: u64) -> bool {
    flags < 32 && flags / 4 <= 4 && off <= i64::MAX as u64
}

/// shm object page `i` after `prev` (if `has_prev`): in range and strictly
/// after the previous index (`lemma_shm_push`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == shm_page_ok_spec(has_prev, prev, i),
))]
pub const fn shm_page_ok(has_prev: bool, prev: u64, i: u64) -> bool {
    let after = if has_prev { prev < i } else { true };
    i <= MAX_SHM_INDEX && after
}

/// shm mapping record fields other than VMA containment: page-aligned,
/// non-empty, known prot, bounded file offset, target object in range.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == shm_map_spec(start, end, file_off, prot, kind, x, nobjs, nfiles),
        r ==> end - start >= PG,
))]
pub const fn shm_map_ok(
    start: u64,
    end: u64,
    file_off: u64,
    prot: u64,
    kind: u64,
    x: u64,
    nobjs: usize,
    nfiles: usize,
) -> bool {
    let pg = PG as u64;
    let aligned = start % pg == 0 && end % pg == 0 && file_off % pg == 0 && start < end;
    let target = match kind {
        SHM_ANON => x < nobjs as u64,
        SHM_FILE => x < nfiles as u64,
        _ => false,
    };
    aligned && target && prot <= PROT_NONE && file_off <= MAX_SHM_FILE_OFF
}

/// `[start, end)` lies inside the VMA `[vs, ve)`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (vs <= start && end <= ve),
))]
pub const fn vma_inside(vs: u64, ve: u64, start: u64, end: u64) -> bool {
    vs <= start && end <= ve
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const STATE_WORDS: usize = 6;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_IMAGE_THREADS: usize = 256;
/// Most signal actions a process has (Linux `_NSIG`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_SIGACTS: usize = 64;

/// State blob layout: `STATE_WORDS` header words, then 4 words per signal
/// action; word 5 must equal the importer's action count. When accepted,
/// every word `apply_state` reads (`i < STATE_WORDS + 4 * nact`) lies
/// inside the blob.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires nact <= MAX_SIGACTS,
    ensures r == (len == (STATE_WORDS + 4 * nact) * 8 && n_word == nact as u64),
        r ==> len % 8 == 0 && len / 8 == STATE_WORDS + 4 * nact,
))]
pub const fn state_layout_ok(len: usize, nact: usize, n_word: u64) -> bool {
    n_word == nact as u64 && len == (STATE_WORDS + 4 * nact) * 8
}

/// Thread blob: an 8-byte active tid, then whole `rec`-byte records, at
/// most `MAX_IMAGE_THREADS`. `Some(k)`: exactly `k` full records, so every
/// `chunks(rec)` piece is a full record. Total: `rec == 0` (a corrupt
/// record size) is rejected, never divided by, and `None` happens exactly
/// when no such `k` exists, so every well-formed blob is accepted and
/// every malformed count is refused (the importer maps `None` to EINVAL).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures match r {
        Some(k) => rec > 0 && len >= 8 && k <= MAX_IMAGE_THREADS
            && (len - 8) as int == k as int * rec as int,
        None => rec == 0 || len < 8
            || (len - 8) as int % rec as int != 0
            || (len - 8) as int / rec as int > MAX_IMAGE_THREADS as int,
    },
))]
pub const fn threads_count(len: usize, rec: usize) -> Option<usize> {
    if rec == 0 || len < 8 {
        return None;
    }
    let body = len - 8;
    if body % rec != 0 {
        return None;
    }
    let k = body / rec;
    if k > MAX_IMAGE_THREADS {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(body as int, rec as int);
        assert(rec as int * (body as int / rec as int) == (body as int / rec as int) * rec as int) by (nonlinear_arith);
    }
    Some(k)
}

/// fd record header: slot in range, cloexec a 0/1 word, a path only on
/// path-carrying kinds. When accepted, `fd` indexes a `max`-slot table.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (fd < max as u64 && ce <= 1 && (has_path || path_empty)),
))]
pub const fn fd_rec_ok(fd: u64, max: usize, ce: u64, has_path: bool, path_empty: bool) -> bool {
    let in_table = fd < max as u64;
    in_table && ce <= 1 && (has_path || path_empty)
}

/// Orphan page table: bytes the entry after `tag` consumes from a table
/// with `rest` bytes left, or `None` for a bad tag / truncated digest.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (if tag == 0 { Some(0usize) } else if tag == 1 && rest >= DIGEST_BYTES { Some(DIGEST_BYTES) } else { None::<usize> }),
        match r { Some(n) => n <= rest, None => true },
))]
pub const fn orphan_entry(rest: usize, tag: u8) -> Option<usize> {
    if tag == 0 {
        Some(0)
    } else if tag == 1 && rest >= DIGEST_BYTES {
        Some(DIGEST_BYTES)
    } else {
        None
    }
}

/// Bytes of the file page at `off`: a full page, or the tail.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires off < len,
    ensures r == page_len_spec(len, off), 0 < r <= PG, off + r <= len,
))]
pub const fn page_len(len: usize, off: usize) -> usize {
    let left = len - off;
    if left < PG { left } else { PG }
}

/// Charge `n` orphan bytes against the importer's remaining `budget`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == take_spec(budget, n),
))]
pub const fn budget_take(budget: usize, n: usize) -> Option<usize> {
    if n > budget { None } else { Some(budget - n) }
}

/// A 0/1 flag word.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (if v == 0 { Some(false) } else if v == 1 { Some(true) } else { None::<bool> }),
))]
pub const fn flag_word(v: u64) -> Option<bool> {
    if v == 0 {
        Some(false)
    } else if v == 1 {
        Some(true)
    } else {
        None
    }
}

/// A zombie record: a known parent, a positive i32 vpid, a u32 status.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (parent < nprocs as u64 && vpid >= 1 && vpid <= 0x7fff_ffff && status <= 0xffff_ffff),
))]
pub const fn zombie_ok(parent: u64, nprocs: usize, vpid: u64, status: u64) -> bool {
    parent < nprocs as u64 && vpid != 0 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64
}
