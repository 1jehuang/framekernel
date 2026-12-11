//! Verus: the fork CoW reference ledger (row "CoW / fork refcount"). Every
//! frame's `cowref` count equals the number of user page-table entries that
//! reference it, minus one, and the teardown walker visits each live user
//! entry exactly once and terminates.
//!
//! State: the page-table memory as a map from table frame to its 512
//! entries, the level of each table, which tables are live (and which are
//! roots), and the `cowref` count of every frame. The ledger [`refs`] is
//! not a ghost counter that steps update by hand: it is computed from the
//! table contents, as the multiset of frames named by every *counted* entry
//! of every table ([`counted`]: a private or CoW user leaf, or a user table
//! link, exactly the entries `destroy_entry` releases through `cowref`).
//!
//! The invariant [`inv`] (`exact`):
//! - `cnt(f) + 1 == refs(f)` for every referenced frame, `cnt(f) == 0` for
//!   the others (with `exact == false`, only `refs(f) <= cnt(f) + 1`: the
//!   safety half, which also survives the deliberate leak of an
//!   unacknowledged CoW break, `cow_break_commit`);
//! - every counted link names a live table one level down, and a link in
//!   private form (not `shared_link_spec`) is its table's only reference;
//! - every live table that is not a root is referenced (no orphan subtree);
//! - a dead table contributes nothing (its entries were all released);
//! - no level-1 entry carries both `FLAG_SHARED` and `FLAG_COW`.
//!
//! Proved: [`lemma_destroy_from`], the recursive walker
//! `paging::fork_tree::destroy`, and [`lemma_destroy`], its entry point
//! `destroy_user_pml4`, modelled by [`destroy_from`] with the production
//! loop bounds (256 PML4 slots, 512 below) and the production decision
//! `destroy_entry` per entry (through its named contract
//! `fork_plan::destroy_post`, with `cowref::put` as `put_post`).
//! Termination: `decreases (level, slots - i)`. Exactly once: each visited
//! entry leaves the ledger as it is visited; a second visit would put the
//! count twice (breaking `cnt + 1 == refs`), a skipped entry would leave a
//! dead table with a nonzero row or an orphan live subtree (both excluded
//! by `inv`).
//!
//! Building steps (each from `inv` to `inv`, over the production decisions'
//! named contracts): root/table allocation [`lemma_add_table`], kernel slot
//! copy [`lemma_kernel_slot`] (`root_slot_post`), `share_tree` link
//! [`lemma_share_slot`] (`root_slot_post`, `share_post`, `shared_link`),
//! `populate_slot` CoW alias [`lemma_cow_alias`] (`cow_candidate`,
//! `mark_spec`), cache alias [`lemma_alias_shared`], private leaf copy
//! [`lemma_copy_leaf`] (`copy_leaf_post`), deep table copy
//! [`lemma_copy_table`] (`private_link`), and `cow_fault`'s in-place upgrade
//! [`lemma_break_in_place`] (which also proves the frame was the sole
//! mapping) and copy [`lemma_break_copy`] (`break_post`, acked put or leak).
//! Error paths free the partial child root through [`lemma_destroy`].
//! `drop_covered` with its recursive retirement [`lemma_drop_covered`] and
//! `unshare_link`'s commit plus retirement [`lemma_unshare_commit`] (both
//! over [`lemma_unlink`]). `unshare_link`'s fill loop: `push_down` Keep
//! [`lemma_fill_keep`], Share [`lemma_fill_share`] (copy stays unreferenced
//! for the commit), lost CAS [`lemma_fill_retry`]; level-1 slots and the
//! `cow_share`-refused fallback reuse the `populate_slot` lemmas. The code's
//! publish-first commit equals the modelled clear/put/publish
//! [`lemma_unshare_commit_order`].
//!
//! Call-site refinement (lint, not proof): `scripts/verify-fork-tree-steps.py`
//! requires every page-table write in `paging::fork_tree` and `cow_fault`
//! to be one of the steps above, behind the guards its lemma assumes.
//! Trusted: that the loops visit the slots the walker does, and that each
//! step's CAS and `cowref` RMW compose as the single step modelled. Concurrency: the
//! `cowref` steps are single CAS (`cowref_step::lemma_history`), table
//! writes happen under the root lock, and the failed-CAS retry paths of
//! fork (share then put) leave the state unchanged.
#![cfg(verus_keep_ghost)]
#![allow(unused)]

use crate::cowref_step::{put_post, share_post, MAX_EXTRA};
use crate::fork_plan::*;
use vstd::prelude::*;

verus! {

pub struct St {
    /// Every table frame that was ever a table (dead ones keep zero rows).
    pub order: Seq<u64>,
    pub live: Set<u64>,
    pub roots: Set<u64>,
    pub tab: spec_fn(u64) -> Seq<u64>,
    pub lvl: spec_fn(u64) -> nat,
    pub cnt: spec_fn(u64) -> u32,
    /// References deliberately leaked by an unacknowledged CoW break
    /// (`cow_break_commit`, `COW_LEAKED_FRAMES`): never released.
    pub leak: spec_fn(u64) -> nat,
}

/// Entries `destroy` walks in a level-`lv` table.
pub open spec fn nslots(lv: nat) -> nat {
    if lv == 4 { KERNEL_HALF as nat } else { 512 }
}

/// An entry whose frame holds one `cowref` reference.
pub open spec fn counted(lv: nat, i: int, e: u64) -> bool {
    if lv == 1 {
        e & (P | PROT_NONE) != 0 && e & SHARED == 0
    } else {
        !(lv == 4 && (i >= KERNEL_HALF as int || e & U == 0)) && e & P != 0 && e & HUGE == 0
    }
}

/// References entry `e` (slot `i` of a level-`lv` table) holds on `x`.
pub open spec fn rc(lv: nat, i: int, e: u64, x: u64) -> nat {
    if counted(lv, i, e) && e & ADDR == x { 1 } else { 0 }
}

pub open spec fn row(es: Seq<u64>, lv: nat, n: nat, x: u64) -> nat
    decreases n,
{
    if n == 0 { 0 } else { row(es, lv, (n - 1) as nat, x) + rc(lv, n - 1, es[n - 1], x) }
}

pub open spec fn tref(s: St, t: u64, x: u64) -> nat {
    row((s.tab)(t), (s.lvl)(t), nslots((s.lvl)(t)), x)
}

pub open spec fn sum(s: St, k: nat, x: u64) -> nat
    decreases k,
{
    if k == 0 || k > s.order.len() { 0 } else { sum(s, (k - 1) as nat, x) + tref(s, s.order[k - 1], x) }
}

/// The ledger: how many counted entries of all tables name frame `x`.
pub open spec fn refs(s: St, x: u64) -> nat {
    sum(s, s.order.len(), x)
}

/// `cowref` holds one count per reference beyond the first.
pub open spec fn cnt_rel(r: nat, c: u32) -> bool {
    (r == 0 && c == 0) || c as nat + 1 == r
}

pub open spec fn link_ok(s: St, t: u64, i: int) -> bool {
    let lv = (s.lvl)(t);
    let e = (s.tab)(t)[i];
    counted(lv, i, e) ==> if lv > 1 {
        s.live.contains(e & ADDR) && (s.lvl)(e & ADDR) == lv - 1
            && (!shared_link_spec(e) ==> refs(s, e & ADDR) == 1)
    } else {
        !s.live.contains(e & ADDR)
    }
}

pub open spec fn leaf_ok(s: St, t: u64, i: int) -> bool {
    let e = (s.tab)(t)[i];
    (s.lvl)(t) == 1 && e & SHARED != 0 ==> e & COW == 0
}

pub open spec fn inv_struct(s: St) -> bool {
    &&& s.order.no_duplicates()
    &&& forall|t: u64| #[trigger] s.live.contains(t) ==> s.order.contains(t)
    &&& forall|t: u64| #[trigger] s.roots.contains(t) ==> s.live.contains(t)
    &&& forall|t: u64| #[trigger] s.order.contains(t) ==> (s.tab)(t).len() == 512 && 1 <= (s.lvl)(t) <= 4
    &&& forall|t: u64, x: u64| s.order.contains(t) && !s.live.contains(t) ==> #[trigger] tref(s, t, x) == 0
}

/// `ex`: tables whose last reference is being dropped right now (the
/// walker's stack); they may be unreferenced without being roots.
pub open spec fn inv(s: St, ex: Set<u64>) -> bool {
    &&& inv_struct(s)
    &&& forall|f: u64| #[trigger] cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f))
    &&& forall|f: u64| #[trigger] s.live.contains(f) ==> (s.leak)(f) == 0
    &&& forall|t: u64, i: int| s.live.contains(t) && 0 <= i < nslots((s.lvl)(t)) ==> #[trigger] link_ok(s, t, i)
    &&& forall|t: u64, i: int| s.live.contains(t) && 0 <= i < 512 ==> #[trigger] leaf_ok(s, t, i)
    &&& forall|t: u64| #[trigger] s.live.contains(t) && refs(s, t) == 0 ==> s.roots.contains(t) || ex.contains(t)
}

// ---------------------------------------------------------------- state ops

pub open spec fn write(s: St, t: u64, j: int, v: u64) -> St {
    St { tab: |x: u64| if x == t { (s.tab)(t).update(j, v) } else { (s.tab)(x) }, ..s }
}

pub open spec fn setc(s: St, f: u64, c: u32) -> St {
    St { cnt: |x: u64| if x == f { c } else { (s.cnt)(x) }, ..s }
}

/// `cowref::put` / `cow_put` (the unique result allowed by `put_post`).
pub open spec fn put_model(c: u32) -> Option<u32> {
    if c == 0 { None } else { Some((c - 1) as u32) }
}

pub proof fn lemma_put_model(c: u32, r: Option<u32>)
    requires put_post(c, r),
    ensures r == put_model(c),
{
}

pub open spec fn put(s: St, f: u64) -> St {
    match put_model((s.cnt)(f)) { None => s, Some(n) => setc(s, f, n) }
}

pub open spec fn kill(s: St, t: u64) -> St {
    St { live: s.live.remove(t), roots: s.roots.remove(t), ..s }
}

/// A decision function meeting `destroy_entry`'s contract everywhere (the
/// production function is one: Verus proves its `ensures destroy_post`).
pub open spec fn dec_ok(dec: spec_fn(nat, int, u64) -> Teardown) -> bool {
    forall|l: nat, i: int, e: u64| 1 <= l <= 4 && 0 <= i < 512
        ==> destroy_post(l as usize, i as usize, e, #[trigger] dec(l, i, e))
}

/// `paging::fork_tree::destroy(m, t, lv)` from entry `i` on: the loop over
/// `0..256` (PML4) or `0..512`, `destroy_entry` per entry, then `m.free(t)`
/// (`dealloc_frame`: a `cowref` put). Level 0 is a leaf frame: only the
/// free. Visiting an entry releases it (the model clears it, a ghost mark:
/// production frees the whole table instead).
pub open spec fn destroy_from(s: St, t: u64, lv: nat, i: nat, dec: spec_fn(nat, int, u64) -> Teardown) -> St
    decreases lv, nslots(lv) - i,
{
    if lv == 0 {
        put(s, t)
    } else if lv > 4 {
        s
    } else if i >= nslots(lv) {
        put(kill(s, t), t)
    } else {
        let e = (s.tab)(t)[i as int];
        let s1 = write(s, t, i as int, 0);
        let s2 = match dec(lv, i as int, e) {
            Teardown::Skip => s1,
            Teardown::Unshare(_b) => s1,
            Teardown::Private(b) => destroy_from(s1, b, (lv - 1) as nat, 0, dec),
            Teardown::PutLink(b) => match put_model((s1.cnt)(b)) {
                Some(c) => setc(s1, b, c),
                None => destroy_from(s1, b, (lv - 1) as nat, 0, dec),
            },
        };
        destroy_from(s2, t, lv, i + 1, dec)
    }
}

// ------------------------------------------------------------ bit lemmas

proof fn lemma_bits(e: u64)
    ensures
        e & W == 0 && e & (P | HUGE | COW) == (P | COW) ==> e & P != 0 && e & HUGE == 0,
        e & (P | U | HUGE) == (P | U) ==> e & P != 0 && e & U != 0 && e & HUGE == 0,
        e & (P | U | COW | COW_W) == (P | U | COW | COW_W) ==> e & P != 0 && e & COW != 0,
        e & P != 0 ==> e & (P | PROT_NONE) != 0,
        0u64 & P == 0 && 0u64 & (P | PROT_NONE) == 0 && 0u64 & U == 0,
{
    lemma_k();
    assert(e & 2u64 == 0 && e & (1u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64) ==> e & 1u64 != 0 && e & 0x80u64 == 0) by (bit_vector);
    assert(e & (1u64 | 4u64 | 0x80u64) == (1u64 | 4u64) ==> e & 1u64 != 0 && e & 4u64 != 0 && e & 0x80u64 == 0) by (bit_vector);
    assert(e & (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64) == (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64) ==> e & 1u64 != 0 && e & 0x800u64 != 0) by (bit_vector);
    assert(e & 1u64 != 0 ==> e & (1u64 | 0x400u64) != 0) by (bit_vector);
    assert(0u64 & 1u64 == 0 && 0u64 & (1u64 | 0x400u64) == 0 && 0u64 & 4u64 == 0) by (bit_vector);
}

/// `destroy_entry`'s contract releases through `cowref` exactly the counted
/// entries, naming their frame.
pub proof fn lemma_dec(l: nat, i: int, e: u64, r: Teardown)
    requires 1 <= l <= 4, 0 <= i < 512, destroy_post(l as usize, i as usize, e, r),
    ensures
        counted(l, i, e) <==> (r is Private || r is PutLink),
        match r {
            Teardown::Private(a) => a == e & ADDR && (l > 1 ==> !shared_link_spec(e)),
            Teardown::PutLink(a) => a == e & ADDR && l > 1 && shared_link_spec(e),
            _ => true,
        },
{
    lemma_bits(e);
}

pub proof fn lemma_zero_uncounted(l: nat, i: int)
    ensures !counted(l, i, 0u64),
{
    lemma_bits(0u64);
}

// ------------------------------------------------------- ledger arithmetic

pub open spec fn at(lv: nat, j: int, e: u64, x: u64) -> nat {
    if j < nslots(lv) { rc(lv, j, e, x) } else { 0 }
}

proof fn lemma_row_write(es: Seq<u64>, lv: nat, n: nat, j: int, v: u64, x: u64)
    requires 0 <= j < es.len(), n <= es.len(),
    ensures
        row(es.update(j, v), lv, n, x) + (if j < n { rc(lv, j, es[j], x) } else { 0 })
            == row(es, lv, n, x) + (if j < n { rc(lv, j, v, x) } else { 0 }),
    decreases n,
{
    if n > 0 {
        lemma_row_write(es, lv, (n - 1) as nat, j, v, x);
    }
}

proof fn lemma_row_ge(es: Seq<u64>, lv: nat, n: nat, j: int, x: u64)
    requires 0 <= j < n, n <= es.len(),
    ensures row(es, lv, n, x) >= rc(lv, j, es[j], x),
    decreases n,
{
    if j < n - 1 {
        lemma_row_ge(es, lv, (n - 1) as nat, j, x);
    }
}

proof fn lemma_row_zero(es: Seq<u64>, lv: nat, n: nat, x: u64)
    requires n <= es.len(), forall|j: int| 0 <= j < n ==> !counted(lv, j, #[trigger] es[j]),
    ensures row(es, lv, n, x) == 0,
    decreases n,
{
    if n > 0 {
        lemma_row_zero(es, lv, (n - 1) as nat, x);
    }
}

proof fn lemma_row_ext(a: Seq<u64>, b: Seq<u64>, lv: nat, n: nat, x: u64)
    requires n <= a.len(), n <= b.len(), forall|j: int| 0 <= j < n ==> a[j] == b[j],
    ensures row(a, lv, n, x) == row(b, lv, n, x),
    decreases n,
{
    if n > 0 {
        lemma_row_ext(a, b, lv, (n - 1) as nat, x);
    }
}

/// Sum over `order[..k]` when only table `t`'s row changed, by `dn - dold`.
proof fn lemma_sum_one(s: St, s2: St, k: nat, t: u64, x: u64, dold: nat, dnew: nat)
    requires
        s2.order == s.order, k <= s.order.len(), s.order.no_duplicates(),
        forall|y: u64| y != t ==> #[trigger] tref(s2, y, x) == tref(s, y, x),
        tref(s2, t, x) + dold == tref(s, t, x) + dnew,
    ensures
        sum(s2, k, x) + (if s.order.subrange(0, k as int).contains(t) { dold } else { 0 })
            == sum(s, k, x) + (if s.order.subrange(0, k as int).contains(t) { dnew } else { 0 }),
    decreases k,
{
    if k > 0 {
        let k1 = (k - 1) as nat;
        lemma_sum_one(s, s2, k1, t, x, dold, dnew);
        let pre = s.order.subrange(0, k1 as int);
        let cur = s.order.subrange(0, k as int);
        assert(cur[k1 as int] == s.order[k1 as int]);
        assert(forall|m: int| 0 <= m < k1 ==> pre[m] == #[trigger] cur[m]);
        if s.order[k1 as int] == t {
            assert(cur.contains(t));
            if pre.contains(t) {
                let m = choose|m: int| 0 <= m < pre.len() && pre[m] == t;
                assert(s.order[m] == s.order[k1 as int]);
            }
        } else {
            if cur.contains(t) {
                let m = choose|m: int| 0 <= m < cur.len() && cur[m] == t;
                assert(pre[m] == t);
                assert(pre.contains(t));
            }
            if pre.contains(t) {
                let m = choose|m: int| 0 <= m < pre.len() && pre[m] == t;
                assert(cur[m] == t);
                assert(cur.contains(t));
            }
        }
    }
}

proof fn lemma_sum_ge(s: St, k: nat, m: int, x: u64)
    requires 0 <= m < k, k <= s.order.len(),
    ensures sum(s, k, x) >= tref(s, s.order[m], x),
    decreases k,
{
    if m < k - 1 {
        lemma_sum_ge(s, (k - 1) as nat, m, x);
    }
}

/// A counted entry of a known table is in the ledger.
pub proof fn lemma_in_refs(s: St, t: u64, j: int, x: u64)
    requires inv_struct(s), s.order.contains(t), 0 <= j < nslots((s.lvl)(t)),
    ensures refs(s, x) >= rc((s.lvl)(t), j, (s.tab)(t)[j], x),
{
    let m = choose|m: int| 0 <= m < s.order.len() && s.order[m] == t;
    lemma_row_ge((s.tab)(t), (s.lvl)(t), nslots((s.lvl)(t)), j, x);
    lemma_sum_ge(s, s.order.len(), m, x);
}

/// Writing one entry of a known table moves exactly that entry's reference.
pub proof fn lemma_write_refs(s: St, t: u64, j: int, v: u64, x: u64)
    requires inv_struct(s), s.order.contains(t), 0 <= j < 512,
    ensures
        refs(write(s, t, j, v), x) + at((s.lvl)(t), j, (s.tab)(t)[j], x)
            == refs(s, x) + at((s.lvl)(t), j, v, x),
        forall|y: u64| y != t ==> #[trigger] tref(write(s, t, j, v), y, x) == tref(s, y, x),
        tref(write(s, t, j, v), t, x) + at((s.lvl)(t), j, (s.tab)(t)[j], x)
            == tref(s, t, x) + at((s.lvl)(t), j, v, x),
{
    let s2 = write(s, t, j, v);
    let lv = (s.lvl)(t);
    let es = (s.tab)(t);
    let n = nslots(lv);
    assert forall|y: u64| y != t implies #[trigger] tref(s2, y, x) == tref(s, y, x) by {}
    assert((s2.tab)(t) == es.update(j, v));
    if j < n {
        lemma_row_write(es, lv, n, j, v, x);
    } else {
        lemma_row_ext(es.update(j, v), es, lv, n, x);
    }
    lemma_sum_one(s, s2, s.order.len(), t, x, at(lv, j, es[j], x), at(lv, j, v, x));
    assert(s.order.subrange(0, s.order.len() as int) =~= s.order);
}


// ------------------------------------------------------------- the walker

/// The ledger depends only on the table contents and levels.
pub proof fn lemma_refs_eq(s: St, s2: St, x: u64)
    requires s2.order == s.order, s2.tab == s.tab, s2.lvl == s.lvl,
    ensures refs(s2, x) == refs(s, x),
{
    lemma_sum_eq(s, s2, s.order.len(), x);
}

/// Changing only a count keeps the table structure and every link.
pub proof fn lemma_cnt_only(s1: St, s2: St)
    requires inv_struct(s1), s2 == (St { cnt: s2.cnt, ..s1 }),
    ensures
        inv_struct(s2),
        forall|x: u64| #[trigger] refs(s2, x) == refs(s1, x),
        forall|t: u64, i: int| #[trigger] link_ok(s2, t, i) == link_ok(s1, t, i),
        forall|t: u64, i: int| #[trigger] leaf_ok(s2, t, i) == leaf_ok(s1, t, i),
{
    assert forall|x: u64| #[trigger] refs(s2, x) == refs(s1, x) by { lemma_refs_eq(s1, s2, x); }
    assert forall|t: u64, x: u64| s2.order.contains(t) && !s2.live.contains(t) implies #[trigger] tref(s2, t, x) == 0 by {
        assert(tref(s2, t, x) == tref(s1, t, x));
    }
    assert forall|t: u64, i: int| #[trigger] link_ok(s2, t, i) == link_ok(s1, t, i) by {
        let e = (s1.tab)(t)[i];
        assert(refs(s2, e & ADDR) == refs(s1, e & ADDR));
    }
}

proof fn lemma_sum_eq(s: St, s2: St, k: nat, x: u64)
    requires s2.order == s.order, s2.tab == s.tab, s2.lvl == s.lvl,
    ensures sum(s2, k, x) == sum(s, k, x),
    decreases k,
{
    if k > 0 { lemma_sum_eq(s, s2, (k - 1) as nat, x); }
}

/// Clearing entry `i` of live table `t` drops exactly that entry's reference
/// and keeps every invariant clause that does not mention its frame.
proof fn lemma_clear(s: St, t: u64, i: int, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(t), 0 <= i < nslots((s.lvl)(t)),
    ensures ({
        let s1 = write(s, t, i, 0);
        let e = (s.tab)(t)[i];
        let lv = (s.lvl)(t);
        &&& inv_struct(s1)
        &&& s1.live == s.live && s1.roots == s.roots && s1.cnt == s.cnt && s1.leak == s.leak
        &&& s1.lvl == s.lvl && s1.order == s.order
        &&& (s1.tab)(t)[i] == 0
        &&& forall|y: u64| y != t ==> #[trigger] (s1.tab)(y) == (s.tab)(y)
        &&& forall|j: int| 0 <= j < 512 && j != i ==> #[trigger] (s1.tab)(t)[j] == (s.tab)(t)[j]
        &&& forall|x: u64| #[trigger] refs(s1, x) + rc(lv, i, e, x) == refs(s, x)
        &&& forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < 512 ==> #[trigger] leaf_ok(s1, t2, i2)
        &&& forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2))
            && !(counted(lv, i, e) && (s1.tab)(t2)[i2] & ADDR == e & ADDR) ==> #[trigger] link_ok(s1, t2, i2)
    }),
{
    let s1 = write(s, t, i, 0);
    let e = (s.tab)(t)[i];
    let lv = (s.lvl)(t);
    lemma_zero_uncounted(lv, i);
    assert(0u64 & SHARED == 0) by { lemma_k(); assert(0u64 & 0x200u64 == 0) by (bit_vector); }
    assert forall|x: u64| #[trigger] refs(s1, x) + rc(lv, i, e, x) == refs(s, x) by {
        lemma_write_refs(s, t, i, 0, x);
    }
    assert forall|y: u64, x: u64| s1.order.contains(y) && !s1.live.contains(y) implies #[trigger] tref(s1, y, x) == 0 by {
        lemma_write_refs(s, t, i, 0, x);
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s1, t2, i2) by {
        assert(leaf_ok(s, t2, i2));
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2))
        && !(counted(lv, i, e) && (s1.tab)(t2)[i2] & ADDR == e & ADDR) implies #[trigger] link_ok(s1, t2, i2) by {
        assert(link_ok(s, t2, i2));
        let e2 = (s1.tab)(t2)[i2];
        if counted((s1.lvl)(t2), i2, e2) && !(t2 == t && i2 == i) {
            assert(refs(s1, e2 & ADDR) + rc(lv, i, e, e2 & ADDR) == refs(s, e2 & ADDR));
        }
    }
}

/// A frame the ledger counts is named by a counted entry of a live table.
pub proof fn lemma_refs_witness(s: St, x: u64, k: nat) -> (r: (u64, int))
    requires inv_struct(s), k <= s.order.len(), sum(s, k, x) > 0,
    ensures s.live.contains(r.0), 0 <= r.1 < nslots((s.lvl)(r.0)),
        rc((s.lvl)(r.0), r.1, (s.tab)(r.0)[r.1], x) == 1,
    decreases k,
{
    let k1 = (k - 1) as nat;
    if sum(s, k1, x) > 0 {
        lemma_refs_witness(s, x, k1)
    } else {
        let t = s.order[k1 as int];
        assert(s.order.contains(t));
        let j = lemma_row_witness((s.tab)(t), (s.lvl)(t), nslots((s.lvl)(t)), x);
        (t, j)
    }
}

proof fn lemma_row_witness(es: Seq<u64>, lv: nat, n: nat, x: u64) -> (j: int)
    requires row(es, lv, n, x) > 0,
    ensures 0 <= j < n, rc(lv, j, es[j], x) == 1,
    decreases n,
{
    if row(es, lv, (n - 1) as nat, x) > 0 { lemma_row_witness(es, lv, (n - 1) as nat, x) } else { n - 1 }
}

/// Facts the walker keeps for its callers.
pub open spec fn frame_ok(s: St, r: St, lv: nat) -> bool {
    &&& r.order == s.order && r.lvl == s.lvl && r.leak == s.leak
    &&& forall|y: u64| #[trigger] r.live.contains(y) ==> s.live.contains(y)
    &&& forall|y: u64| #[trigger] r.roots.contains(y) ==> s.roots.contains(y)
    &&& forall|y: u64| (s.lvl)(y) > lv ==> (#[trigger] (r.tab)(y) == (s.tab)(y)
        && (s.live.contains(y) ==> r.live.contains(y)) && (s.roots.contains(y) ==> r.roots.contains(y)))
    &&& forall|x: u64| #[trigger] refs(r, x) <= refs(s, x)
}

/// The recursive walker (`destroy` from entry `i` of table `t` at level
/// `lv`, whose last reference is already gone) keeps the ledger exact,
/// kills `t`, and touches no table above `lv`. Terminates (`decreases`).
pub proof fn lemma_destroy_from(s: St, t: u64, lv: nat, i: nat, dec: spec_fn(nat, int, u64) -> Teardown, ex: Set<u64>)
    requires
        dec_ok(dec), 1 <= lv <= 4, i <= nslots(lv),
        inv(s, ex.insert(t)), s.live.contains(t), (s.lvl)(t) == lv, refs(s, t) == 0, !ex.contains(t),
        forall|y: u64| #[trigger] ex.contains(y) ==> (s.lvl)(y) > lv && s.live.contains(y),
        forall|j: int| 0 <= j < i ==> !counted(lv, j, #[trigger] (s.tab)(t)[j]),
    ensures ({
        let r = destroy_from(s, t, lv, i, dec);
        &&& inv(r, ex) && !r.live.contains(t) && frame_ok(s, r, lv)
    }),
    decreases lv, nslots(lv) - i,
{
    let r = destroy_from(s, t, lv, i, dec);
    if i >= nslots(lv) {
        // Every entry released: the table holds nothing, free it.
        let k = kill(s, t);
        assert(cnt_rel(refs(s, t) + (s.leak)(t), (s.cnt)(t)));
        assert((s.cnt)(t) == 0);
        assert(r == k);
        assert forall|x: u64| #[trigger] tref(s, t, x) == 0 by {
            lemma_row_zero((s.tab)(t), lv, nslots(lv), x);
        }
        assert forall|y: u64, x: u64| k.order.contains(y) && !k.live.contains(y) implies #[trigger] tref(k, y, x) == 0 by {
            assert(tref(k, y, x) == tref(s, y, x));
            if y != t { assert(tref(s, y, x) == 0); }
        }
        assert forall|x: u64| #[trigger] refs(k, x) == refs(s, x) by { lemma_refs_eq(s, k, x); }
        assert forall|t2: u64, i2: int| k.live.contains(t2) && 0 <= i2 < nslots((k.lvl)(t2)) implies #[trigger] link_ok(k, t2, i2) by {
            assert(link_ok(s, t2, i2));
            let e2 = (s.tab)(t2)[i2];
            if counted((s.lvl)(t2), i2, e2) && e2 & ADDR == t {
                lemma_in_refs(s, t2, i2, t);
            }
        }
        assert forall|t2: u64, i2: int| k.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(k, t2, i2) by {
            assert(leaf_ok(s, t2, i2));
        }
        assert forall|y: u64| #[trigger] k.live.contains(y) && refs(k, y) == 0 implies k.roots.contains(y) || ex.contains(y) by {
            assert(s.live.contains(y) && refs(s, y) == 0);
        }
        assert forall|f: u64| #[trigger] cnt_rel(refs(k, f) + (k.leak)(f), (k.cnt)(f)) by {
            assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
        }
        assert forall|f: u64| #[trigger] k.live.contains(f) implies (k.leak)(f) == 0 by {
            assert(s.live.contains(f));
        }
        assert forall|x: u64| #[trigger] refs(r, x) <= refs(s, x) by {}
        assert forall|y: u64| (s.lvl)(y) > lv implies (#[trigger] (r.tab)(y) == (s.tab)(y)
            && (s.live.contains(y) ==> r.live.contains(y)) && (s.roots.contains(y) ==> r.roots.contains(y))) by {}
    } else {
        let e = (s.tab)(t)[i as int];
        let s1 = write(s, t, i as int, 0);
        let d = dec(lv, i as int, e);
        assert(destroy_post(lv as usize, i as usize, e, d));
        lemma_dec(lv, i as int, e, d);
        lemma_clear(s, t, i as int, ex.insert(t));
        assert(link_ok(s, t, i as int));
        let a = e & ADDR;
        assert(cnt_rel(refs(s, a) + (s.leak)(a), (s.cnt)(a)));
        let s2 = match d {
            Teardown::Skip => s1,
            Teardown::Unshare(_) => s1,
            Teardown::Private(a) => destroy_from(s1, a, (lv - 1) as nat, 0, dec),
            Teardown::PutLink(a) => match put_model((s1.cnt)(a)) {
                Some(n) => setc(s1, a, n),
                None => destroy_from(s1, a, (lv - 1) as nat, 0, dec),
            },
        };
        assert(r == destroy_from(s2, t, lv, i + 1, dec));
        let ex1 = ex.insert(t);
        lemma_zero_uncounted(lv, i as int);
        if !counted(lv, i as int, e) {
            assert(s2 == s1);
            assert forall|x: u64| #[trigger] refs(s1, x) == refs(s, x) by {
                assert(refs(s1, x) + rc(lv, i as int, e, x) == refs(s, x));
            }
            assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
                assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
            }
            assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex1.contains(y) by {
                assert(s.live.contains(y) && refs(s, y) == 0);
            }
            assert forall|f: u64| #[trigger] s1.live.contains(f) implies (s1.leak)(f) == 0 by { assert(s.live.contains(f)); }
            assert(inv(s2, ex1));
        } else {
            assert(refs(s1, a) + 1 == refs(s, a));
            assert forall|x: u64| x != a implies #[trigger] refs(s1, x) == refs(s, x) by {
                assert(refs(s1, x) + rc(lv, i as int, e, x) == refs(s, x));
            }
            if lv == 1 {
                // A private leaf frame: `destroy(a, 0)` is its `free`.
                assert(!s.live.contains(a));
                assert(s2 == put(s1, a));
                lemma_cnt_only(s1, s2);
                assert forall|x: u64| #[trigger] refs(s2, x) == refs(s1, x) by { lemma_refs_eq(s1, s2, x); }
                assert forall|f: u64| #[trigger] cnt_rel(refs(s2, f) + (s2.leak)(f), (s2.cnt)(f)) by {
                    assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
                    lemma_refs_eq(s1, s2, f);
                }
                assert forall|y: u64| #[trigger] s2.live.contains(y) && refs(s2, y) == 0 implies s2.roots.contains(y) || ex1.contains(y) by {
                    assert(s.live.contains(y) && refs(s, y) == 0);
                }
                assert forall|f: u64| #[trigger] s2.live.contains(f) implies (s2.leak)(f) == 0 by { assert(s.live.contains(f)); }
                assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < nslots((s2.lvl)(t2)) implies #[trigger] link_ok(s2, t2, i2) by {
                    assert(link_ok(s, t2, i2));
                    let e2 = (s1.tab)(t2)[i2];
                    if counted((s1.lvl)(t2), i2, e2) && e2 & ADDR == a && (s1.lvl)(t2) > 1 {
                        assert(s.live.contains(a));
                    }
                    if !(counted(lv, i as int, e) && e2 & ADDR == a) { assert(link_ok(s1, t2, i2)); }
                }
                assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s2, t2, i2) by {
                    assert(leaf_ok(s1, t2, i2));
                }
                assert(inv(s2, ex1));
            } else if d is PutLink && (s1.cnt)(a) != 0 {
                // Another link holds the table: drop only this reference.
                let n = ((s1.cnt)(a) - 1) as u32;
                assert(s2 == setc(s1, a, n));
                lemma_cnt_only(s1, s2);
                assert forall|x: u64| #[trigger] refs(s2, x) == refs(s1, x) by { lemma_refs_eq(s1, s2, x); }
                assert(s.live.contains(a) && (s.leak)(a) == 0);
                assert(refs(s, a) >= 2);
                assert forall|f: u64| #[trigger] cnt_rel(refs(s2, f) + (s2.leak)(f), (s2.cnt)(f)) by {
                    assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
                    lemma_refs_eq(s1, s2, f);
                }
                assert forall|y: u64| #[trigger] s2.live.contains(y) && refs(s2, y) == 0 implies s2.roots.contains(y) || ex1.contains(y) by {
                    assert(s.live.contains(y) && refs(s, y) == 0);
                }
                assert forall|f: u64| #[trigger] s2.live.contains(f) implies (s2.leak)(f) == 0 by { assert(s.live.contains(f)); }
                assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < nslots((s2.lvl)(t2)) implies #[trigger] link_ok(s2, t2, i2) by {
                    assert(link_ok(s, t2, i2));
                    let e2 = (s1.tab)(t2)[i2];
                    if counted((s1.lvl)(t2), i2, e2) && e2 & ADDR == a {
                        assert(!(t2 == t && i2 == i));
                        assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
                        assert(refs(s2, a) == refs(s1, a));
                        assert((s.lvl)(t2) > 1);
                        assert(shared_link_spec(e2));
                    }
                    if !(counted(lv, i as int, e) && e2 & ADDR == a) { assert(link_ok(s1, t2, i2)); }
                }
                assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s2, t2, i2) by {
                    assert(leaf_ok(s1, t2, i2));
                }
                assert(inv(s2, ex1));
            } else {
                // The last reference to table `a`: tear its subtree down.
                assert(s.live.contains(a) && (s.leak)(a) == 0 && (s.lvl)(a) == lv - 1);
                assert((s.cnt)(a) == 0);
                assert(refs(s, a) == 1);
                assert(refs(s1, a) == 0);
                assert(s2 == destroy_from(s1, a, (lv - 1) as nat, 0, dec));
                let ex2 = ex1.insert(a);
                assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
                    assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
                }
                assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex2.contains(y) by {
                    if y != a { assert(s.live.contains(y) && refs(s, y) == 0); }
                }
                assert forall|f: u64| #[trigger] s1.live.contains(f) implies (s1.leak)(f) == 0 by { assert(s.live.contains(f)); }
                assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) implies #[trigger] link_ok(s1, t2, i2) by {
                    let e2 = (s1.tab)(t2)[i2];
                    if counted((s1.lvl)(t2), i2, e2) && e2 & ADDR == a {
                        lemma_in_refs(s1, t2, i2, a);
                    }
                }
                assert(inv(s1, ex2));
                assert forall|y: u64| #[trigger] ex1.contains(y) implies (s1.lvl)(y) > (lv - 1) as nat && s1.live.contains(y) by {}
                assert(!ex1.contains(a));
                lemma_destroy_from(s1, a, (lv - 1) as nat, 0, dec, ex1);
                assert(inv(s2, ex1));
            }
        }
        // Continue with entry i + 1.
        assert(frame_ok(s, s2, lv)) by {
            assert forall|x: u64| #[trigger] refs(s2, x) <= refs(s, x) by {
                assert(refs(s2, x) <= refs(s1, x));
                assert(refs(s1, x) + rc(lv, i as int, e, x) == refs(s, x));
            }
        }
        assert(s2.live.contains(t) && (s2.tab)(t) == (s1.tab)(t));
        assert forall|y: u64| #[trigger] ex.contains(y) implies (s2.lvl)(y) > lv && s2.live.contains(y) by {}
        assert forall|j: int| 0 <= j < i + 1 implies !counted(lv, j, #[trigger] (s2.tab)(t)[j]) by {
            if j < i {
                assert((s1.tab)(t)[j] == (s.tab)(t)[j]);
            } else {
                lemma_zero_uncounted(lv, j);
            }
        }
        lemma_destroy_from(s2, t, lv, i + 1, dec, ex);
        assert forall|x: u64| #[trigger] refs(r, x) <= refs(s, x) by {
            assert(refs(r, x) <= refs(s2, x));
            assert(refs(s2, x) <= refs(s, x));
        }
        assert forall|y: u64| (s.lvl)(y) > lv implies (#[trigger] (r.tab)(y) == (s.tab)(y)
            && (s.live.contains(y) ==> r.live.contains(y)) && (s.roots.contains(y) ==> r.roots.contains(y))) by {
            assert((s2.lvl)(y) > lv);
        }
        assert forall|y: u64| #[trigger] r.live.contains(y) implies s.live.contains(y) by { assert(s2.live.contains(y)); }
        assert forall|y: u64| #[trigger] r.roots.contains(y) implies s.roots.contains(y) by { assert(s2.roots.contains(y)); }
    }
}

/// `destroy_user_pml4(root)`: dropping a whole address space (a root that
/// no entry references) keeps the ledger exact and frees the root.
pub proof fn lemma_destroy(s: St, t: u64, dec: spec_fn(nat, int, u64) -> Teardown)
    requires
        dec_ok(dec), inv(s, Set::empty()), s.roots.contains(t), (s.lvl)(t) == 4, refs(s, t) == 0,
    ensures ({
        let r = destroy_from(St { roots: s.roots.remove(t), ..s }, t, 4, 0, dec);
        inv(r, Set::empty()) && !r.live.contains(t) && !r.roots.contains(t)
    }),
{
    let s0 = St { roots: s.roots.remove(t), ..s };
    let ex: Set<u64> = Set::empty();
    assert forall|x: u64| #[trigger] refs(s0, x) == refs(s, x) by { lemma_refs_eq(s, s0, x); }
    assert forall|a: u64, x: u64| s0.order.contains(a) && !s0.live.contains(a) implies #[trigger] tref(s0, a, x) == 0 by {
        assert(tref(s0, a, x) == tref(s, a, x));
    }
    assert forall|a: u64, i: int| s0.live.contains(a) && 0 <= i < nslots((s0.lvl)(a)) implies #[trigger] link_ok(s0, a, i) by {
        assert(link_ok(s, a, i));
        let e = (s.tab)(a)[i];
        assert(refs(s0, e & ADDR) == refs(s, e & ADDR));
    }
    assert forall|a: u64, i: int| s0.live.contains(a) && 0 <= i < 512 implies #[trigger] leaf_ok(s0, a, i) by {
        assert(leaf_ok(s, a, i));
    }
    assert forall|y: u64| #[trigger] s0.live.contains(y) && refs(s0, y) == 0 implies s0.roots.contains(y) || ex.insert(t).contains(y) by {}
    assert forall|f: u64| #[trigger] cnt_rel(refs(s0, f) + (s0.leak)(f), (s0.cnt)(f)) by {
        assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
    }
    assert(inv(s0, ex.insert(t)));
    lemma_destroy_from(s0, t, 4, 0, dec, ex);
}

// ------------------------------------------------------- building steps

/// A fresh table `c` at level `lv` (`alloc_zero`: all entries zero), a
/// root (`share_tree`/`clone_tree`'s `dst`) or not yet linked.
pub open spec fn add_table(s: St, c: u64, lv: nat, root: bool) -> St {
    St {
        order: s.order.push(c),
        live: s.live.insert(c),
        roots: if root { s.roots.insert(c) } else { s.roots },
        tab: |x: u64| if x == c { Seq::new(512, |k: int| 0u64) } else { (s.tab)(x) },
        lvl: |x: u64| if x == c { lv } else { (s.lvl)(x) },
        ..s
    }
}

/// The frame `f` is fresh from the allocator: no entry names it, no count,
/// never leaked (a leaked frame is never freed, so never reallocated).
pub open spec fn fresh(s: St, f: u64) -> bool {
    refs(s, f) == 0 && (s.cnt)(f) == 0 && (s.leak)(f) == 0 && !s.live.contains(f) && !s.order.contains(f)
}

proof fn lemma_mark_bits(e: u64)
    ensures
        mark_spec(e) & ADDR == e & ADDR,
        mark_spec(e) & (P | PROT_NONE | SHARED) == e & (P | PROT_NONE | SHARED),
{
    lemma_k();
    let g = ((e & GEN_MASK) + GEN_ONE) as u64 & GEN_MASK;
    assert((e & 0x07e0_0000_0000_0000u64) <= 0x07e0_0000_0000_0000u64) by (bit_vector);
    assert(g & !0x07e0_0000_0000_0000u64 == 0u64) by (bit_vector)
        requires g == (((e & 0x07e0_0000_0000_0000u64) + 0x20_0000_0000_0000u64) as u64) & 0x07e0_0000_0000_0000u64;
    let w: u64 = if e & (W | COW_W) != 0 { COW_W } else { 0 };
    let m = mark_spec(e);
    assert(m == (e & !(2u64 | 0x07f0_0000_0000_0800u64)) | 0x800u64 | w | g);
    assert((w == 0x10_0000_0000_0000u64 || w == 0u64) && g & !0x07e0_0000_0000_0000u64 == 0u64
        && m == (e & !(2u64 | 0x07f0_0000_0000_0800u64)) | 0x800u64 | w | g
        ==> m & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
            && m & (1u64 | 0x400u64 | 0x200u64) == e & (1u64 | 0x400u64 | 0x200u64)) by (bit_vector);
}

proof fn lemma_break_bits(e: u64, f: u64)
    ensures
        break_spec(e, f) & ADDR == f & ADDR,
        break_spec(e, f) & (P | PROT_NONE | SHARED) == e & (P | PROT_NONE | SHARED),
        break_spec(e, f) & COW == 0,
{
    lemma_k();
    let b = break_spec(e, f);
    assert(b == (e & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64)) | (f & 0x000f_ffff_ffff_f000u64) | 2u64
        ==> b & 0x000f_ffff_ffff_f000u64 == f & 0x000f_ffff_ffff_f000u64
            && b & (1u64 | 0x400u64 | 0x200u64) == e & (1u64 | 0x400u64 | 0x200u64)
            && b & 0x800u64 == 0) by (bit_vector);
}

/// A counted level-1 entry is exactly a live leaf without `FLAG_SHARED`.
proof fn lemma_leaf_counted(i: int, e: u64, v: u64)
    requires v & (P | PROT_NONE | SHARED) == e & (P | PROT_NONE | SHARED),
    ensures counted(1, i, v) == counted(1, i, e),
{
    lemma_k();
    assert(v & (1u64 | 0x400u64 | 0x200u64) == e & (1u64 | 0x400u64 | 0x200u64)
        ==> (v & (1u64 | 0x400u64) != 0) == (e & (1u64 | 0x400u64) != 0)
            && (v & 0x200u64 == 0) == (e & 0x200u64 == 0)) by (bit_vector);
}

proof fn lemma_shared_spec(v: u64)
    ensures shared_link_spec(v) == crate::pt_share::shared_spec(v),
{
    lemma_k();
    crate::pt_share::lemma_k();
    assert((v & 2u64 == 0 && v & (1u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))
        == (v & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))) by (bit_vector);
}

/// Any write into a live table keeps the table structure.
proof fn lemma_write_struct(s: St, t: u64, j: int, v: u64)
    requires inv_struct(s), s.live.contains(t), 0 <= j < 512,
    ensures inv_struct(write(s, t, j, v)),
{
    let s1 = write(s, t, j, v);
    assert forall|y: u64, x: u64| s1.order.contains(y) && !s1.live.contains(y) implies #[trigger] tref(s1, y, x) == 0 by {
        lemma_write_refs(s, t, j, v, x);
    }
}

/// Two distinct counted entries naming `x`: the ledger holds both.
pub proof fn lemma_two(s: St, t0: u64, j0: int, t2: u64, j2: int, x: u64)
    requires
        inv_struct(s), s.live.contains(t0), s.live.contains(t2),
        0 <= j0 < nslots((s.lvl)(t0)), 0 <= j2 < nslots((s.lvl)(t2)), t0 != t2 || j0 != j2,
        rc((s.lvl)(t0), j0, (s.tab)(t0)[j0], x) == 1, rc((s.lvl)(t2), j2, (s.tab)(t2)[j2], x) == 1,
    ensures refs(s, x) >= 2,
{
    let s1 = write(s, t0, j0, 0);
    lemma_write_refs(s, t0, j0, 0, x);
    lemma_zero_uncounted((s.lvl)(t0), j0);
    assert(at((s.lvl)(t0), j0, 0u64, x) == 0);
    assert(at((s.lvl)(t0), j0, (s.tab)(t0)[j0], x) == 1);
    lemma_write_struct(s, t0, j0, 0);
    assert((s1.tab)(t2)[j2] == (s.tab)(t2)[j2]);
    assert((s1.lvl)(t2) == (s.lvl)(t2));
    assert(s1.order.contains(t2));
    lemma_in_refs(s1, t2, j2, x);
}

pub proof fn lemma_ex_mono(s: St, ex: Set<u64>, f: u64)
    requires inv(s, ex),
    ensures inv(s, ex.insert(f)),
{
}

/// Rewriting an entry into one naming the same references (CoW mark, the
/// parent side of a link share, an in-place CoW upgrade, `adopt_link`).
pub proof fn lemma_write_same(s: St, t: u64, j: int, v: u64, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(t), 0 <= j < 512,
        forall|x: u64| #[trigger] at((s.lvl)(t), j, v, x) == at((s.lvl)(t), j, (s.tab)(t)[j], x),
        (s.lvl)(t) == 1 && v & SHARED != 0 ==> v & COW == 0,
        (s.lvl)(t) > 1 && j < nslots((s.lvl)(t)) && counted((s.lvl)(t), j, v) && !shared_link_spec(v)
            ==> refs(s, v & ADDR) == 1,
    ensures inv(write(s, t, j, v), ex),
{
    let s1 = write(s, t, j, v);
    let lv = (s.lvl)(t);
    let old = (s.tab)(t)[j];
    lemma_write_struct(s, t, j, v);
    assert forall|x: u64| #[trigger] refs(s1, x) == refs(s, x) by { lemma_write_refs(s, t, j, v, x); }
    assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
        assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
    }
    assert forall|f: u64| #[trigger] s1.live.contains(f) implies (s1.leak)(f) == 0 by { assert(s.live.contains(f)); }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) implies #[trigger] link_ok(s1, t2, i2) by {
        if t2 == t && i2 == j {
            if counted(lv, j, v) {
                let a = v & ADDR;
                assert(at(lv, j, v, a) == 1);
                assert(rc(lv, j, old, a) == 1);
                assert(link_ok(s, t, j));
                assert(refs(s1, a) == refs(s, a));
            }
        } else {
            assert(link_ok(s, t2, i2));
            let e2 = (s.tab)(t2)[i2];
            assert((s1.tab)(t2)[i2] == e2);
            assert(refs(s1, e2 & ADDR) == refs(s, e2 & ADDR));
        }
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s1, t2, i2) by {
        if !(t2 == t && i2 == j) {
            assert(leaf_ok(s, t2, i2));
            assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
        }
    }
    assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex.contains(y) by {
        assert(s.live.contains(y) && refs(s, y) == 0);
    }
}

/// One more counted entry naming the already referenced frame `a`, with
/// one more `cowref` count (`cowref::share`, `share_step`'s `Some`). A
/// table must then be linked in shared form everywhere.
pub proof fn lemma_add_ref(s: St, t: u64, j: int, v: u64, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(t), 0 <= j < nslots((s.lvl)(t)),
        !counted((s.lvl)(t), j, (s.tab)(t)[j]), counted((s.lvl)(t), j, v),
        refs(s, v & ADDR) >= 1, (s.cnt)(v & ADDR) < MAX_EXTRA,
        (s.lvl)(t) == 1 ==> !s.live.contains(v & ADDR),
        (s.lvl)(t) > 1 ==> shared_link_spec(v) && s.live.contains(v & ADDR)
            && (s.lvl)(v & ADDR) == (s.lvl)(t) - 1,
        forall|t2: u64, i2: int| s.live.contains(t2) && 0 <= i2 < nslots((s.lvl)(t2)) && (s.lvl)(t2) > 1
            && counted((s.lvl)(t2), i2, #[trigger] (s.tab)(t2)[i2]) && (s.tab)(t2)[i2] & ADDR == v & ADDR
            ==> shared_link_spec((s.tab)(t2)[i2]),
    ensures inv(setc(write(s, t, j, v), v & ADDR, ((s.cnt)(v & ADDR) + 1) as u32), ex),
{
    let lv = (s.lvl)(t);
    let a = v & ADDR;
    let c = (s.cnt)(a);
    let s1 = write(s, t, j, v);
    let s2 = setc(s1, a, (c + 1) as u32);
    lemma_write_struct(s, t, j, v);
    assert forall|x: u64| #[trigger] refs(s1, x) == refs(s, x) + rc(lv, j, v, x) by {
        lemma_write_refs(s, t, j, v, x);
    }
    lemma_cnt_only(s1, s2);
    assert forall|f: u64| #[trigger] cnt_rel(refs(s2, f) + (s2.leak)(f), (s2.cnt)(f)) by {
        assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
        assert(refs(s2, f) == refs(s1, f));
    }
    assert forall|f: u64| #[trigger] s2.live.contains(f) implies (s2.leak)(f) == 0 by { assert(s.live.contains(f)); }
    assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < nslots((s2.lvl)(t2)) implies #[trigger] link_ok(s2, t2, i2) by {
        assert(link_ok(s2, t2, i2) == link_ok(s1, t2, i2));
        let e2 = (s1.tab)(t2)[i2];
        if t2 == t && i2 == j {
            assert(refs(s1, a) == refs(s, a) + 1);
        } else {
            assert(link_ok(s, t2, i2));
            assert(e2 == (s.tab)(t2)[i2]);
            assert(refs(s1, e2 & ADDR) >= refs(s, e2 & ADDR));
            if e2 & ADDR != a {
                assert(refs(s1, e2 & ADDR) == refs(s, e2 & ADDR));
            }
        }
    }
    assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s2, t2, i2) by {
        assert(leaf_ok(s2, t2, i2) == leaf_ok(s1, t2, i2));
        if !(t2 == t && i2 == j) {
            assert(leaf_ok(s, t2, i2));
            assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
        }
    }
    assert forall|y: u64| #[trigger] s2.live.contains(y) && refs(s2, y) == 0 implies s2.roots.contains(y) || ex.contains(y) by {
        assert(refs(s2, y) == refs(s1, y));
        assert(s.live.contains(y) && refs(s, y) == 0);
    }
}

/// The first counted entry naming the fresh frame or table `v & ADDR`.
pub proof fn lemma_add_fresh(s: St, t: u64, j: int, v: u64, ex: Set<u64>)
    requires
        inv(s, ex.insert(v & ADDR)), s.live.contains(t), 0 <= j < nslots((s.lvl)(t)),
        !counted((s.lvl)(t), j, (s.tab)(t)[j]), counted((s.lvl)(t), j, v),
        refs(s, v & ADDR) == 0, (s.cnt)(v & ADDR) == 0, (s.leak)(v & ADDR) == 0,
        (s.lvl)(t) == 1 ==> !s.live.contains(v & ADDR),
        (s.lvl)(t) > 1 ==> !shared_link_spec(v) && s.live.contains(v & ADDR)
            && (s.lvl)(v & ADDR) == (s.lvl)(t) - 1,
    ensures inv(write(s, t, j, v), ex),
{
    let lv = (s.lvl)(t);
    let a = v & ADDR;
    let s1 = write(s, t, j, v);
    let ex1 = ex.insert(a);
    lemma_write_struct(s, t, j, v);
    assert forall|x: u64| #[trigger] refs(s1, x) == refs(s, x) + rc(lv, j, v, x) by {
        lemma_write_refs(s, t, j, v, x);
    }
    assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
        assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
    }
    assert forall|f: u64| #[trigger] s1.live.contains(f) implies (s1.leak)(f) == 0 by { assert(s.live.contains(f)); }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) implies #[trigger] link_ok(s1, t2, i2) by {
        let e2 = (s1.tab)(t2)[i2];
        if t2 == t && i2 == j {
            assert(refs(s1, a) == 1);
        } else {
            assert(link_ok(s, t2, i2));
            assert(e2 == (s.tab)(t2)[i2]);
            if counted((s.lvl)(t2), i2, e2) {
                if e2 & ADDR == a {
                    lemma_in_refs(s, t2, i2, a);
                }
                assert(refs(s1, e2 & ADDR) == refs(s, e2 & ADDR));
            }
        }
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s1, t2, i2) by {
        if !(t2 == t && i2 == j) {
            assert(leaf_ok(s, t2, i2));
            assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
        }
    }
    assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex.contains(y) by {
        assert(s.live.contains(y) && refs(s, y) == 0);
        assert(y != a);
    }
}

proof fn lemma_sum_prefix(s: St, s1: St, k: nat, x: u64)
    requires
        k <= s.order.len(), k <= s1.order.len(),
        forall|m: int| 0 <= m < k ==> #[trigger] s1.order[m] == s.order[m] && tref(s1, s.order[m], x) == tref(s, s.order[m], x),
    ensures sum(s1, k, x) == sum(s, k, x),
    decreases k,
{
    if k > 0 {
        assert(s1.order[k - 1] == s.order[k - 1]);
        lemma_sum_prefix(s, s1, (k - 1) as nat, x);
    }
}

/// `alloc_zero`: a fresh zeroed table joins the tree, unreferenced (a
/// root, or about to be linked: `ex`). The ledger does not change.
pub proof fn lemma_add_table(s: St, c: u64, lv: nat, root: bool, ex: Set<u64>)
    requires inv(s, ex), 1 <= lv <= 4, fresh(s, c),
    ensures
        inv(add_table(s, c, lv, root), if root { ex } else { ex.insert(c) }),
        forall|x: u64| #[trigger] refs(add_table(s, c, lv, root), x) == refs(s, x),
{
    let s1 = add_table(s, c, lv, root);
    let ex1 = if root { ex } else { ex.insert(c) };
    let n = s.order.len();
    let z = Seq::new(512, |k: int| 0u64);
    assert((s1.tab)(c) == z);
    assert forall|x: u64| #[trigger] tref(s1, c, x) == 0 by {
        assert forall|k: int| 0 <= k < nslots(lv) implies !counted(lv, k, #[trigger] z[k]) by {
            lemma_zero_uncounted(lv, k);
        }
        lemma_row_zero(z, lv, nslots(lv), x);
    }
    assert forall|y: u64, x: u64| y != c implies #[trigger] tref(s1, y, x) == tref(s, y, x) by {}
    assert forall|x: u64| #[trigger] refs(s1, x) == refs(s, x) by {
        assert forall|m: int| 0 <= m < n implies #[trigger] s1.order[m] == s.order[m] && tref(s1, s.order[m], x) == tref(s, s.order[m], x) by {
            assert(s.order.contains(s.order[m]));
        }
        lemma_sum_prefix(s, s1, n, x);
        assert(s1.order[n as int] == c);
    }
    assert(s1.order.no_duplicates()) by {
        assert forall|p: int, q: int| 0 <= p < s1.order.len() && 0 <= q < s1.order.len() && p != q
            implies s1.order[p] != s1.order[q] by {
            if p < n && q < n {
            } else if p < n {
                assert(s.order.contains(s.order[p]));
            } else if q < n {
                assert(s.order.contains(s.order[q]));
            }
        }
    }
    assert forall|y: u64, x: u64| s1.order.contains(y) && !s1.live.contains(y) implies #[trigger] tref(s1, y, x) == 0 by {
        if y != c {
            let m = choose|m: int| 0 <= m < s1.order.len() && s1.order[m] == y;
            assert(m < n);
            assert(s.order.contains(y));
        }
    }
    assert forall|t: u64| #[trigger] s1.order.contains(t) implies (s1.tab)(t).len() == 512 && 1 <= (s1.lvl)(t) <= 4 by {
        if t != c {
            let m = choose|m: int| 0 <= m < s1.order.len() && s1.order[m] == t;
            assert(m < n);
            assert(s.order.contains(t));
        }
    }
    assert forall|t: u64| #[trigger] s1.live.contains(t) implies s1.order.contains(t) by {
        if t != c {
            assert(s.order.contains(t));
            let m = choose|m: int| 0 <= m < s.order.len() && s.order[m] == t;
            assert(s1.order[m] == t);
        } else {
            assert(s1.order[n as int] == c);
        }
    }
    assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
        assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) implies #[trigger] link_ok(s1, t2, i2) by {
        if t2 == c {
            lemma_zero_uncounted(lv, i2);
        } else {
            assert(link_ok(s, t2, i2));
            let e2 = (s.tab)(t2)[i2];
            if counted((s.lvl)(t2), i2, e2) && e2 & ADDR == c {
                lemma_in_refs(s, t2, i2, c);
            }
        }
    }
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s1, t2, i2) by {
        if t2 == c {
            assert(0u64 & SHARED == 0) by { lemma_k(); assert(0u64 & 0x200u64 == 0) by (bit_vector); }
        } else {
            assert(leaf_ok(s, t2, i2));
        }
    }
    assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex1.contains(y) by {
        if y != c { assert(s.live.contains(y)); }
    }
}

// ----------------------------------------- the production building steps

/// `clone_tree`/`share_tree`: copy root slot `i` of the parent (entry `e`)
/// into the fresh child root `dst` when `root_slot` says `Kernel(k)`.
pub proof fn lemma_kernel_slot(s: St, dst: u64, i: usize, e: u64, r: RootSlot, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(dst), (s.lvl)(dst) == 4, i < 512, (s.tab)(dst)[i as int] == 0,
        root_slot_post(i, e, r),
    ensures
        match r { RootSlot::Kernel(k) => inv(write(s, dst, i as int, k), ex), _ => true },
{
    if let RootSlot::Kernel(k) = r {
        lemma_zero_uncounted(4, i as int);
        assert(!counted(4, i as int, k));
        lemma_write_same(s, dst, i as int, k, ex);
    }
}

/// `share_tree`, user slot `i`, `root_slot` = `Link`, `cow_share` took a
/// reference (`share_step` = `Some`), the CAS installed `n =
/// pt_share::shared_link(e)` in the parent and the child got `n`.
pub open spec fn share_link_step(s: St, src: u64, dst: u64, i: int, n: u64) -> St {
    setc(write(write(s, src, i, n), dst, i, n), n & ADDR, ((s.cnt)(n & ADDR) + 1) as u32)
}

pub proof fn lemma_share_slot(s: St, src: u64, dst: u64, i: usize, r: RootSlot, sh: Option<u32>, n: u64, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(src), s.live.contains(dst), src != dst,
        (s.lvl)(src) == 4, (s.lvl)(dst) == 4, i < 512, (s.tab)(dst)[i as int] == 0,
        root_slot_post(i, (s.tab)(src)[i as int], r), r is Link,
        share_post((s.cnt)((s.tab)(src)[i as int] & ADDR), sh), sh is Some,
        n == ((s.tab)(src)[i as int] & !crate::pt_share::W) | crate::pt_share::TBL_SHARED,
    ensures inv(share_link_step(s, src, dst, i as int, n), ex),
{
    let j = i as int;
    let e = (s.tab)(src)[j];
    let a = e & ADDR;
    lemma_k();
    crate::pt_share::lemma_k();
    assert(n == (e & !2u64) | 0x800u64 && e & (1u64 | 4u64 | 0x80u64) == (1u64 | 4u64)
        ==> n & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
            && n & 1u64 != 0 && n & 4u64 != 0 && n & 0x80u64 == 0 && e & 1u64 != 0 && e & 4u64 != 0
            && e & 0x80u64 == 0 && n & 2u64 == 0 && n & (1u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))
        by (bit_vector);
    assert(counted(4, j, e) && counted(4, j, n) && n & ADDR == a && shared_link_spec(n));
    lemma_shared_child_copy(s, src, dst, j, n, sh, ex);
}

/// Successful push_down(Share) in an unshare copy uses the same two writes
/// and one cowref increment as root sharing, at the child table's level.
/// `counted` and address equality express the present, non-huge preserved
/// link. `shared_link_spec` requires the installed link to be non-writable.
pub proof fn lemma_shared_child_copy(s: St, src: u64, dst: u64, j: int, n: u64, sh: Option<u32>, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(src), s.live.contains(dst), src != dst,
        1 < (s.lvl)(src) <= 4, (s.lvl)(dst) == (s.lvl)(src),
        0 <= j < nslots((s.lvl)(src)), j < 512, (s.tab)(dst)[j] == 0,
        counted((s.lvl)(src), j, (s.tab)(src)[j]), counted((s.lvl)(src), j, n),
        n & ADDR == (s.tab)(src)[j] & ADDR, shared_link_spec(n),
        share_post((s.cnt)(n & ADDR), sh), sh is Some,
    ensures inv(share_link_step(s, src, dst, j, n), ex),
{
    let lv = (s.lvl)(src);
    let e = (s.tab)(src)[j];
    let a = e & ADDR;
    assert forall|x: u64| #[trigger] at(lv, j, n, x) == at(lv, j, e, x) by {}
    lemma_write_same(s, src, j, n, ex);
    let s1 = write(s, src, j, n);
    assert(link_ok(s, src, j));
    lemma_in_refs(s1, src, j, a);
    lemma_zero_uncounted(lv, j);
    assert((s1.tab)(dst)[j] == 0);
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) && (s1.lvl)(t2) > 1
        && counted((s1.lvl)(t2), i2, #[trigger] (s1.tab)(t2)[i2]) && (s1.tab)(t2)[i2] & ADDR == n & ADDR
        implies shared_link_spec((s1.tab)(t2)[i2]) by {
        if !(t2 == src && i2 == j) {
            assert(link_ok(s1, t2, i2));
            if !shared_link_spec((s1.tab)(t2)[i2]) {
                lemma_two(s1, src, j, t2, i2, a);
            }
        }
    }
    lemma_add_ref(s1, dst, j, n, ex);
}

/// `populate_slot` at level 1, live fork: `cow_candidate(e)`, `cow_share`
/// took a reference, `cow_mark` CAS rewrote the parent leaf to
/// `cow_mark_entry(e)` and the child got the same entry.
pub open spec fn cow_alias_step(s: St, src: u64, dst: u64, i: int, m: u64) -> St {
    setc(write(write(s, src, i, m), dst, i, m), m & ADDR, ((s.cnt)(m & ADDR) + 1) as u32)
}

pub proof fn lemma_cow_alias(s: St, src: u64, dst: u64, i: int, sh: Option<u32>, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(src), s.live.contains(dst), src != dst,
        (s.lvl)(src) == 1, (s.lvl)(dst) == 1, 0 <= i < 512, (s.tab)(dst)[i] == 0,
        // `cow_candidate((s.tab)(src)[i])` returned true (its `ensures`).
        (s.tab)(src)[i] & (P | U | SHARED | HUGE | G) == (P | U),
        share_post((s.cnt)((s.tab)(src)[i] & ADDR), sh), sh is Some,
    ensures inv(cow_alias_step(s, src, dst, i, mark_spec((s.tab)(src)[i])), ex),
{
    let e = (s.tab)(src)[i];
    let m = mark_spec(e);
    let a = e & ADDR;
    lemma_mark_bits(e);
    lemma_leaf_counted(i, e, m);
    lemma_k();
    assert(e & (1u64 | 4u64 | 0x200u64 | 0x80u64 | 0x100u64) == (1u64 | 4u64)
        ==> e & (1u64 | 0x400u64) != 0 && e & 0x200u64 == 0) by (bit_vector);
    assert(counted(1, i, e) && counted(1, i, m));
    assert forall|x: u64| #[trigger] at(1, i, m, x) == at(1, i, e, x) by {}
    assert(m & SHARED == 0);
    lemma_write_same(s, src, i, m, ex);
    let s1 = write(s, src, i, m);
    assert(link_ok(s, src, i));
    lemma_in_refs(s1, src, i, a);
    lemma_zero_uncounted(1, i);
    assert((s1.tab)(dst)[i] == 0);
    assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) && (s1.lvl)(t2) > 1
        && counted((s1.lvl)(t2), i2, #[trigger] (s1.tab)(t2)[i2]) && (s1.tab)(t2)[i2] & ADDR == m & ADDR
        implies shared_link_spec((s1.tab)(t2)[i2]) by {
        assert(link_ok(s1, t2, i2));
    }
    lemma_add_ref(s1, dst, i, m, ex);
}

/// A lost `cow_mark` CAS: the reference `cow_share` took is dropped again
/// (`free`, a `cowref` put), leaving the count as it was.
pub proof fn lemma_share_retry(c: u32)
    requires c < MAX_EXTRA,
    ensures put_model((c + 1) as u32) == Some(c),
{
}

/// `populate_slot` at level 1, `is_alias_leaf(e)`, `share` succeeded: the
/// child gets `e` itself (a `shared_refs` reference, not `cowref`).
pub proof fn lemma_alias_shared(s: St, src: u64, dst: u64, i: int, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(src), s.live.contains(dst),
        (s.lvl)(src) == 1, (s.lvl)(dst) == 1, 0 <= i < 512, (s.tab)(dst)[i] == 0,
        (s.tab)(src)[i] & SHARED != 0,
    ensures inv(write(s, dst, i, (s.tab)(src)[i]), ex),
{
    let e = (s.tab)(src)[i];
    lemma_zero_uncounted(1, i);
    assert(!counted(1, i, e));
    assert(leaf_ok(s, src, i));
    lemma_write_same(s, dst, i, e, ex);
}

/// `populate_slot` at level 1, a private copy: the child gets
/// `v = fork_copy_leaf(e, f)` for the fresh frame `f` (`alloc_leaf`).
pub proof fn lemma_copy_leaf(s: St, dst: u64, i: int, e: u64, f: u64, v: u64, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(dst), (s.lvl)(dst) == 1, 0 <= i < 512, (s.tab)(dst)[i] == 0,
        e & (P | PROT_NONE) != 0, f & ADDR == f, fresh(s, f), copy_leaf_post(e, f, v),
    ensures inv(write(s, dst, i, v), ex),
{
    lemma_k();
    assert(v & (1u64 | 0x400u64 | 4u64) == e & (1u64 | 0x400u64 | 4u64) && e & (1u64 | 0x400u64) != 0
        ==> v & (1u64 | 0x400u64) != 0) by (bit_vector);
    assert(counted(1, i, v));
    lemma_zero_uncounted(1, i);
    lemma_ex_mono(s, ex, f);
    lemma_add_fresh(s, dst, i, v, ex);
}

/// `populate_slot` at level 2..4, a deep copy: a fresh table `c` (`alloc_zero`)
/// linked by `v = pt_share::private_link(e, c)` (then filled by `populate`,
/// slot by slot, with these same steps).
pub proof fn lemma_copy_table(s: St, dst: u64, i: int, e: u64, c: u64, v: u64, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(dst), 2 <= (s.lvl)(dst) <= 4, 0 <= i < nslots((s.lvl)(dst)),
        (s.tab)(dst)[i] == 0,
        // `populate_slot` reached the copy: live, user, not huge.
        e & P != 0, e & U != 0, e & HUGE == 0,
        c & ADDR == c, fresh(s, c),
        // `private_link`'s `ensures`.
        v & ADDR == c, v & crate::pt_share::P == e & crate::pt_share::P,
        v & crate::pt_share::U == e & crate::pt_share::U,
        v & crate::pt_share::HUGE == e & crate::pt_share::HUGE, !crate::pt_share::shared_spec(v),
    ensures inv(write(add_table(s, c, ((s.lvl)(dst) - 1) as nat, false), dst, i, v), ex),
{
    let lv = (s.lvl)(dst);
    lemma_k();
    crate::pt_share::lemma_k();
    lemma_shared_spec(v);
    lemma_add_table(s, c, (lv - 1) as nat, false, ex);
    let s1 = add_table(s, c, (lv - 1) as nat, false);
    assert(dst != c);
    assert((s1.tab)(dst)[i] == 0);
    lemma_zero_uncounted(lv, i);
    assert(counted(lv, i, v));
    lemma_add_fresh(s1, dst, i, v, ex);
}

/// `cow_fault`, `cow_break_step` = `InPlace(n)` with `shared` read as
/// production does (`FLAG_COW` and `cowref::is_shared`): the leaf was the
/// frame's only mapping, and the upgrade keeps the ledger.
pub proof fn lemma_break_in_place(s: St, t: u64, i: int, shared: bool, r: CowStep, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(t), (s.lvl)(t) == 1, 0 <= i < 512,
        shared == ((s.tab)(t)[i] & COW != 0 && (s.cnt)((s.tab)(t)[i] & ADDR) > 0),
        break_post((s.tab)(t)[i], shared, r), r is InPlace,
    ensures
        refs(s, (s.tab)(t)[i] & ADDR) == 1, (s.leak)((s.tab)(t)[i] & ADDR) == 0,
        match r { CowStep::InPlace(n) => inv(write(s, t, i, n), ex), _ => true },
{
    let e = (s.tab)(t)[i];
    let a = e & ADDR;
    lemma_k();
    assert(e & (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64) == (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64)
        ==> e & 0x800u64 != 0 && e & (1u64 | 0x400u64) != 0) by (bit_vector);
    assert(leaf_ok(s, t, i));
    assert(counted(1, i, e));
    lemma_in_refs(s, t, i, a);
    assert(cnt_rel(refs(s, a) + (s.leak)(a), (s.cnt)(a)));
    if let CowStep::InPlace(n) = r {
        lemma_break_bits(e, a);
        assert(a & ADDR == a) by { assert(e & 0x000f_ffff_ffff_f000u64 & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64) by (bit_vector); }
        lemma_leaf_counted(i, e, n);
        assert forall|x: u64| #[trigger] at(1, i, n, x) == at(1, i, e, x) by {}
        lemma_write_same(s, t, i, n, ex);
    }
}

/// `cow_fault`, `cow_break_step` = `Copy`: the leaf now maps the fresh
/// copy `f` (`cow_break_entry(e, f)`), then `cow_break_commit` drops the
/// old frame's reference once the shootdown is acknowledged (`acked`:
/// `dealloc_frame`, a `cowref` put) or leaks it (`COW_LEAKED_FRAMES`).
pub open spec fn break_copy_step(s: St, t: u64, i: int, n: u64, acked: bool) -> St {
    let old = (s.tab)(t)[i] & ADDR;
    let s1 = write(s, t, i, n);
    if acked { put(s1, old) } else { St { leak: |x: u64| if x == old { (s1.leak)(x) + 1 } else { (s1.leak)(x) }, ..s1 } }
}

pub proof fn lemma_break_copy(s: St, t: u64, i: int, shared: bool, r: CowStep, f: u64, acked: bool, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(t), (s.lvl)(t) == 1, 0 <= i < 512,
        break_post((s.tab)(t)[i], shared, r), r is Copy,
        f & ADDR == f, fresh(s, f),
    ensures inv(break_copy_step(s, t, i, break_spec((s.tab)(t)[i], f), acked), ex),
{
    let e = (s.tab)(t)[i];
    let a = e & ADDR;
    let n = break_spec(e, f);
    lemma_k();
    assert(e & (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64) == (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64)
        ==> e & 0x800u64 != 0 && e & (1u64 | 0x400u64) != 0) by (bit_vector);
    assert(leaf_ok(s, t, i));
    assert(counted(1, i, e));
    lemma_break_bits(e, f);
    lemma_leaf_counted(i, e, n);
    assert(n & ADDR == f);
    assert(link_ok(s, t, i));
    assert(!s.live.contains(a));
    lemma_in_refs(s, t, i, a);
    assert(a != f);
    let s1 = write(s, t, i, n);
    let r2 = break_copy_step(s, t, i, n, acked);
    lemma_write_struct(s, t, i, n);
    assert forall|x: u64| #[trigger] refs(s1, x) + rc(1, i, e, x) == refs(s, x) + rc(1, i, n, x) by {
        lemma_write_refs(s, t, i, n, x);
    }
    assert(refs(s1, a) + 1 == refs(s, a));
    assert(refs(s1, f) == 1);
    assert forall|x: u64| x != a && x != f implies #[trigger] refs(s1, x) == refs(s, x) by {
        assert(refs(s1, x) + rc(1, i, e, x) == refs(s, x) + rc(1, i, n, x));
    }
    assert(r2.order == s1.order && r2.tab == s1.tab && r2.lvl == s1.lvl && r2.live == s1.live && r2.roots == s1.roots);
    assert forall|x: u64| #[trigger] refs(r2, x) == refs(s1, x) by { lemma_refs_eq(s1, r2, x); }
    assert(inv_struct(r2)) by {
        assert forall|y: u64, x: u64| r2.order.contains(y) && !r2.live.contains(y) implies #[trigger] tref(r2, y, x) == 0 by {
            assert(tref(r2, y, x) == tref(s1, y, x));
        }
    }
    assert forall|x: u64| #[trigger] cnt_rel(refs(r2, x) + (r2.leak)(x), (r2.cnt)(x)) by {
        assert(cnt_rel(refs(s, x) + (s.leak)(x), (s.cnt)(x)));
        if x == a {
            if acked {
                assert(r2 == put(s1, a));
            }
        }
    }
    assert forall|x: u64| #[trigger] r2.live.contains(x) implies (r2.leak)(x) == 0 by { assert(s.live.contains(x)); }
    assert forall|t2: u64, i2: int| r2.live.contains(t2) && 0 <= i2 < nslots((r2.lvl)(t2)) implies #[trigger] link_ok(r2, t2, i2) by {
        let e2 = (s1.tab)(t2)[i2];
        if !(t2 == t && i2 == i) {
            assert(link_ok(s, t2, i2));
            assert(e2 == (s.tab)(t2)[i2]);
            if counted((s.lvl)(t2), i2, e2) && (s.lvl)(t2) > 1 {
                assert(s.live.contains(e2 & ADDR));
                if e2 & ADDR == f { lemma_in_refs(s, t2, i2, f); }
                assert(refs(r2, e2 & ADDR) == refs(s, e2 & ADDR));
            }
        }
    }
    assert forall|t2: u64, i2: int| r2.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(r2, t2, i2) by {
        if !(t2 == t && i2 == i) {
            assert(leaf_ok(s, t2, i2));
            assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
        }
    }
    assert forall|y: u64| #[trigger] r2.live.contains(y) && refs(r2, y) == 0 implies r2.roots.contains(y) || ex.contains(y) by {
        assert(s.live.contains(y));
        assert(y != a && y != f);
        assert(refs(s, y) == 0);
    }
}

/// Successful unshare adoption changes permission bits but neither moves a
/// reference nor changes a count. Input bit equalities are adopt_link's
/// postconditions. The production sole-holder test observes zero extra refs.
pub proof fn lemma_adopt_slot(s: St, t: u64, i: int, v: u64, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(t), 1 < (s.lvl)(t) <= 4,
        0 <= i < nslots((s.lvl)(t)), i < 512,
        counted((s.lvl)(t), i, (s.tab)(t)[i]),
        (s.cnt)((s.tab)(t)[i] & ADDR) == 0,
        v & ADDR == (s.tab)(t)[i] & ADDR, v & P == (s.tab)(t)[i] & P,
        v & HUGE == (s.tab)(t)[i] & HUGE, v & U == (s.tab)(t)[i] & U,
    ensures inv(write(s, t, i, v), ex), refs(s, v & ADDR) == 1,
{
    let lv = (s.lvl)(t);
    let old = (s.tab)(t)[i];
    let a = old & ADDR;
    lemma_in_refs(s, t, i, a);
    assert(cnt_rel(refs(s, a) + (s.leak)(a), (s.cnt)(a)));
    assert forall|x: u64| #[trigger] at(lv, i, v, x) == at(lv, i, old, x) by {}
    lemma_write_same(s, t, i, v, ex);
}

/// Successful clear (drop_covered), or replacement by a different table
/// (unshare copy), removes exactly one reference to the old live table. The
/// observed put result authorizes retirement iff no entry still names it.
/// This is about the old table only, not recursive destruction or publication
/// of all entries of the copy.
pub proof fn lemma_detached_old(s: St, t: u64, i: int, v: u64, a: u64, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(t), s.live.contains(a),
        0 <= i < nslots((s.lvl)(t)), i < 512,
        at((s.lvl)(t), i, (s.tab)(t)[i], a) == 1, at((s.lvl)(t), i, v, a) == 0,
    ensures refs(write(s, t, i, v), a) + 1 == refs(s, a),
        put_model((s.cnt)(a)).is_none() <==> refs(write(s, t, i, v), a) == 0,
        cnt_rel(refs(write(s, t, i, v), a), (put(write(s, t, i, v), a).cnt)(a)),
{
    lemma_write_refs(s, t, i, v, a);
    assert(cnt_rel(refs(s, a) + (s.leak)(a), (s.cnt)(a)));
    assert((s.leak)(a) == 0);
}

/// Clearing a counted table link `t[i]` (to `a`, one level down) and putting
/// `a`'s count: the shared step of `drop_covered` (clear) and
/// `unshare_link`'s commit (replace). Either another link still holds `a`
/// (count decremented, ledger exact) or this was its last reference and `a`
/// is live, unreferenced and owed retirement (`ex.insert(a)`).
pub proof fn lemma_unlink(s: St, t: u64, i: int, ex: Set<u64>)
    requires
        inv(s, ex), s.live.contains(t), 2 <= (s.lvl)(t) <= 4, 0 <= i < nslots((s.lvl)(t)),
        counted((s.lvl)(t), i, (s.tab)(t)[i]), !ex.contains((s.tab)(t)[i] & ADDR),
    ensures ({
        let a = (s.tab)(t)[i] & ADDR;
        let s1 = write(s, t, i, 0);
        &&& s.live.contains(a) && (s.lvl)(a) == (s.lvl)(t) - 1 && a != t
        &&& inv_struct(s1) && cnt_rel(refs(s, a), (s.cnt)(a))
        &&& refs(s1, a) + 1 == refs(s, a)
        &&& forall|x: u64| x != a ==> #[trigger] refs(s1, x) == refs(s, x)
        &&& s1.live == s.live && s1.roots == s.roots && s1.cnt == s.cnt && s1.leak == s.leak
        &&& s1.lvl == s.lvl && s1.order == s.order
        &&& (s.cnt)(a) == 0 ==> refs(s1, a) == 0 && inv(s1, ex.insert(a))
        &&& (s.cnt)(a) != 0 ==> inv(setc(s1, a, ((s.cnt)(a) - 1) as u32), ex)
    }),
{
    let lv = (s.lvl)(t);
    let e = (s.tab)(t)[i];
    let a = e & ADDR;
    let s1 = write(s, t, i, 0);
    lemma_clear(s, t, i, ex);
    assert(link_ok(s, t, i));
    assert(cnt_rel(refs(s, a) + (s.leak)(a), (s.cnt)(a)));
    assert(refs(s1, a) + 1 == refs(s, a));
    assert forall|x: u64| x != a implies #[trigger] refs(s1, x) == refs(s, x) by {
        assert(refs(s1, x) + rc(lv, i, e, x) == refs(s, x));
    }
    assert(s.live.contains(a) && (s.leak)(a) == 0);
    if (s.cnt)(a) != 0 {
        let n = ((s.cnt)(a) - 1) as u32;
        let s2 = setc(s1, a, n);
        lemma_cnt_only(s1, s2);
        assert forall|x: u64| #[trigger] refs(s2, x) == refs(s1, x) by { lemma_refs_eq(s1, s2, x); }
        assert(refs(s, a) >= 2);
        assert forall|f: u64| #[trigger] cnt_rel(refs(s2, f) + (s2.leak)(f), (s2.cnt)(f)) by {
            assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
            lemma_refs_eq(s1, s2, f);
        }
        assert forall|y: u64| #[trigger] s2.live.contains(y) && refs(s2, y) == 0 implies s2.roots.contains(y) || ex.contains(y) by {
            assert(s.live.contains(y) && refs(s, y) == 0);
        }
        assert forall|f: u64| #[trigger] s2.live.contains(f) implies (s2.leak)(f) == 0 by { assert(s.live.contains(f)); }
        assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < nslots((s2.lvl)(t2)) implies #[trigger] link_ok(s2, t2, i2) by {
            assert(link_ok(s, t2, i2));
            let e2 = (s1.tab)(t2)[i2];
            if counted((s1.lvl)(t2), i2, e2) && e2 & ADDR == a {
                assert(!(t2 == t && i2 == i)) by { lemma_zero_uncounted(lv, i); }
                assert((s1.tab)(t2)[i2] == (s.tab)(t2)[i2]);
                assert(refs(s2, a) == refs(s1, a));
                assert((s.lvl)(t2) > 1);
                assert(shared_link_spec(e2));
            }
            if !(counted(lv, i, e) && e2 & ADDR == a) { assert(link_ok(s1, t2, i2)); }
        }
        assert forall|t2: u64, i2: int| s2.live.contains(t2) && 0 <= i2 < 512 implies #[trigger] leaf_ok(s2, t2, i2) by {
            assert(leaf_ok(s1, t2, i2));
        }
        assert(inv(s2, ex));
    } else {
        assert(refs(s, a) == 1);
        assert(refs(s1, a) == 0);
        let ex2 = ex.insert(a);
        assert forall|f: u64| #[trigger] cnt_rel(refs(s1, f) + (s1.leak)(f), (s1.cnt)(f)) by {
            assert(cnt_rel(refs(s, f) + (s.leak)(f), (s.cnt)(f)));
        }
        assert forall|y: u64| #[trigger] s1.live.contains(y) && refs(s1, y) == 0 implies s1.roots.contains(y) || ex2.contains(y) by {
            if y != a { assert(s.live.contains(y) && refs(s, y) == 0); }
        }
        assert forall|f: u64| #[trigger] s1.live.contains(f) implies (s1.leak)(f) == 0 by { assert(s.live.contains(f)); }
        assert forall|t2: u64, i2: int| s1.live.contains(t2) && 0 <= i2 < nslots((s1.lvl)(t2)) implies #[trigger] link_ok(s1, t2, i2) by {
            let e2 = (s1.tab)(t2)[i2];
            if counted((s1.lvl)(t2), i2, e2) && e2 & ADDR == a {
                lemma_in_refs(s1, t2, i2, a);
            }
        }
        assert(inv(s1, ex2));
    }
}

/// `drop_covered`, one dropped link with its recursive retirement: the
/// cleared slot `t[i]` (`m.cas(t, i, e, 0)`), then `cow_put(a)`, and on its
/// `false` (last reference) `retire_subtree(a, level - 1)`, which runs
/// `destroy` (modelled by [`destroy_from`]) after the flush. The ledger stays
/// exact and `a` is freed exactly when nothing links it any more.
pub proof fn lemma_drop_covered(s: St, t: u64, i: int, dec: spec_fn(nat, int, u64) -> Teardown)
    requires
        dec_ok(dec), inv(s, Set::empty()), s.live.contains(t), 2 <= (s.lvl)(t) <= 4,
        0 <= i < nslots((s.lvl)(t)), counted((s.lvl)(t), i, (s.tab)(t)[i]),
    ensures ({
        let a = (s.tab)(t)[i] & ADDR;
        let s1 = write(s, t, i, 0);
        let r = match put_model((s1.cnt)(a)) {
            Some(c) => setc(s1, a, c),
            None => destroy_from(s1, a, ((s.lvl)(t) - 1) as nat, 0, dec),
        };
        &&& inv(r, Set::empty())
        &&& (put_model((s1.cnt)(a)).is_none() <==> refs(s1, a) == 0)
        &&& (put_model((s1.cnt)(a)).is_none() ==> !r.live.contains(a))
    }),
{
    let ex: Set<u64> = Set::empty();
    let a = (s.tab)(t)[i] & ADDR;
    let lv = (s.lvl)(t);
    let s1 = write(s, t, i, 0);
    lemma_unlink(s, t, i, ex);
    assert((s1.cnt)(a) == (s.cnt)(a));
    if (s.cnt)(a) == 0 {
        assert(put_model((s1.cnt)(a)).is_none());
        assert forall|y: u64| #[trigger] ex.contains(y) implies (s1.lvl)(y) > (lv - 1) as nat && s1.live.contains(y) by {}
        lemma_destroy_from(s1, a, (lv - 1) as nat, 0, dec, ex);
        assert(!destroy_from(s1, a, (lv - 1) as nat, 0, dec).live.contains(a));
    } else {
        assert(refs(s, a) >= 2);
        assert(refs(s1, a) >= 1);
    }
}

/// `unshare_link`'s commit with its recursive retirement: the filled private
/// copy `n` (live, unreferenced: `ex = {n}`) replaces the shared link to `a`
/// (`m.cas(table, i, e, private_link(e, new))`), then `cow_put(a)` and, on
/// the last reference, `retire_subtree(a, child)`. Modelled as clear, put,
/// publish (the publish touches only `t[i]`, the put only `a`'s count, and
/// retirement only `a`'s subtree, below `t`). The ledger stays exact: the
/// children pushed down into `n` keep the extra reference the copy took,
/// and retiring `a` returns the one `a` held.
pub proof fn lemma_unshare_commit(s: St, t: u64, i: int, v: u64, dec: spec_fn(nat, int, u64) -> Teardown)
    requires
        dec_ok(dec), inv(s, Set::empty().insert(v & ADDR)), s.live.contains(t), 2 <= (s.lvl)(t) <= 4,
        0 <= i < nslots((s.lvl)(t)), counted((s.lvl)(t), i, (s.tab)(t)[i]),
        counted((s.lvl)(t), i, v), !shared_link_spec(v),
        s.live.contains(v & ADDR), (s.lvl)(v & ADDR) == (s.lvl)(t) - 1,
        refs(s, v & ADDR) == 0, (s.cnt)(v & ADDR) == 0,
    ensures ({
        let a = (s.tab)(t)[i] & ADDR;
        let s1 = write(s, t, i, 0);
        let r = match put_model((s1.cnt)(a)) {
            Some(c) => write(setc(s1, a, c), t, i, v),
            None => destroy_from(write(s1, t, i, v), a, ((s.lvl)(t) - 1) as nat, 0, dec),
        };
        &&& a != v & ADDR
        &&& inv(r, Set::empty())
        &&& (put_model((s1.cnt)(a)).is_none() ==> !r.live.contains(a) && r.live.contains(v & ADDR))
    }),
{
    let n = v & ADDR;
    let lv = (s.lvl)(t);
    let e = (s.tab)(t)[i];
    let a = e & ADDR;
    let em: Set<u64> = Set::empty();
    let exn = em.insert(n);
    let s1 = write(s, t, i, 0);
    lemma_in_refs(s, t, i, a);
    assert(a != n);
    lemma_unlink(s, t, i, exn);
    lemma_zero_uncounted(lv, i);
    assert((s1.tab)(t)[i] == 0);
    if (s.cnt)(a) != 0 {
        let c = ((s.cnt)(a) - 1) as u32;
        let s2 = setc(s1, a, c);
        lemma_cnt_only(s1, s2);
        assert(refs(s2, n) == refs(s1, n)) by { lemma_refs_eq(s1, s2, n); }
        assert(exn =~= em.insert(n));
        lemma_add_fresh(s2, t, i, v, em);
    } else {
        let ea = em.insert(a);
        assert(exn.insert(a) =~= ea.insert(n));
        lemma_add_fresh(s1, t, i, v, ea);
        let s3 = write(s1, t, i, v);
        lemma_write_refs(s1, t, i, v, a);
        assert(refs(s3, a) == 0);
        assert forall|y: u64| #[trigger] em.contains(y) implies (s3.lvl)(y) > (lv - 1) as nat && s3.live.contains(y) by {}
        lemma_destroy_from(s3, a, (lv - 1) as nat, 0, dec, em);
        let r = destroy_from(s3, a, (lv - 1) as nat, 0, dec);
        // `n` is now linked, so an exact ledger keeps it live.
        lemma_write_refs(s1, t, i, v, n);
        assert(refs(s3, n) == 1);
        assert(link_ok(r, t, i) || !r.live.contains(t));
        assert((s3.lvl)(t) > lv - 1);
        assert((r.tab)(t) == (s3.tab)(t) && r.live.contains(t));
        assert(link_ok(r, t, i));
        assert(r.live.contains(n));
    }
}

// ------------------------------------------------- unshare_link fill loop

/// The production commit order of `unshare_link`: publish the private copy
/// `v` over `t[i]` first (`m.cas(table, i, e, private_link(e, new))`), then
/// `cow_put(a)` and, on the last reference, `retire_subtree(a, child)`.
pub open spec fn unshare_commit_code(s: St, t: u64, i: int, v: u64, dec: spec_fn(nat, int, u64) -> Teardown) -> St {
    let a = (s.tab)(t)[i] & ADDR;
    let pubd = write(s, t, i, v);
    match put_model((pubd.cnt)(a)) {
        Some(c) => setc(pubd, a, c),
        None => destroy_from(pubd, a, ((s.lvl)(t) - 1) as nat, 0, dec),
    }
}

/// The code's publish-first order is the same state as the modelled clear,
/// put, publish of [`lemma_unshare_commit`], so that lemma covers the code.
pub proof fn lemma_unshare_commit_order(s: St, t: u64, i: int, v: u64, dec: spec_fn(nat, int, u64) -> Teardown)
    requires 0 <= i < (s.tab)(t).len(),
    ensures ({
        let a = (s.tab)(t)[i] & ADDR;
        let s1 = write(s, t, i, 0);
        unshare_commit_code(s, t, i, v, dec) == match put_model((s1.cnt)(a)) {
            Some(c) => write(setc(s1, a, c), t, i, v),
            None => destroy_from(write(s1, t, i, v), a, ((s.lvl)(t) - 1) as nat, 0, dec),
        }
    }),
{
    let a = (s.tab)(t)[i] & ADDR;
    let s1 = write(s, t, i, 0);
    let w = write(s, t, i, v);
    let w1 = write(s1, t, i, v);
    assert((w1.tab)(t) =~= (w.tab)(t));
    assert(w1.tab =~= w.tab);
    assert(w1 == w);
    match put_model((s1.cnt)(a)) {
        Some(c) => {
            let x = setc(w, a, c);
            let y = write(setc(s1, a, c), t, i, v);
            assert(x.tab =~= y.tab);
            assert(x.cnt =~= y.cnt);
            assert(x == y);
        },
        None => {},
    }
}

/// Fill loop, `push_down(c) == Keep` (`c` not present): `new[j] = c`
/// copies an uncounted entry into the unlinked copy, moving no reference.
pub proof fn lemma_fill_keep(s: St, dst: u64, j: int, c: u64, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(dst), 1 < (s.lvl)(dst) <= 4, 0 <= j < 512,
        (s.tab)(dst)[j] == 0, c & P == 0,
    ensures inv(write(s, dst, j, c), ex),
        forall|x: u64| #[trigger] refs(write(s, dst, j, c), x) == refs(s, x),
{
    let lv = (s.lvl)(dst);
    lemma_zero_uncounted(lv, j);
    assert(!counted(lv, j, c));
    assert forall|x: u64| #[trigger] at(lv, j, c, x) == at(lv, j, (s.tab)(dst)[j], x) by {}
    lemma_write_same(s, dst, j, c, ex);
    assert forall|x: u64| #[trigger] refs(write(s, dst, j, c), x) == refs(s, x) by {
        lemma_write_refs(s, dst, j, c, x);
    }
}

/// Fill loop, `push_down(c) == Share(n)` with `cow_share` taking a
/// reference and the parent holding `n` (the CAS from `c` won, or `c == n`
/// and the code skips the CAS: the write is then a no-op): the copy links
/// the same child in shared form ([`lemma_shared_child_copy`]). The
/// premises on `c` and `n` are `push_down`'s `ensures`. The copy `new`
/// stays unreferenced with no count, as the commit requires.
pub proof fn lemma_fill_share(s: St, t: u64, new: u64, j: int, n: u64, sh: Option<u32>, ex: Set<u64>)
    requires inv(s, ex), s.live.contains(t), s.live.contains(new), t != new,
        2 <= (s.lvl)(t) <= 3, (s.lvl)(new) == (s.lvl)(t), 0 <= j < 512, (s.tab)(new)[j] == 0,
        (s.tab)(t)[j] & (P | HUGE) == P,
        crate::pt_share::shared_spec(n), n & ADDR == (s.tab)(t)[j] & ADDR,
        sh is Some, share_post((s.cnt)(n & ADDR), sh),
    ensures ({
        let r = share_link_step(s, t, new, j, n);
        &&& inv(r, ex)
        &&& n & ADDR != new
        &&& refs(r, new) == refs(s, new) && (r.cnt)(new) == (s.cnt)(new)
        &&& r.live == s.live && r.lvl == s.lvl
    }),
{
    let lv = (s.lvl)(t);
    let c = (s.tab)(t)[j];
    let a = c & ADDR;
    lemma_k();
    crate::pt_share::lemma_k();
    assert(n & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
        ==> n & 2u64 == 0 && n & (1u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
            && n & 1u64 != 0 && n & 0x80u64 == 0) by (bit_vector);
    assert(c & (1u64 | 0x80u64) == 1u64 ==> c & 1u64 != 0 && c & 0x80u64 == 0) by (bit_vector);
    assert(counted(lv, j, c) && counted(lv, j, n) && shared_link_spec(n));
    assert(link_ok(s, t, j));
    assert((s.lvl)(a) == lv - 1);
    assert(a != new);
    lemma_shared_child_copy(s, t, new, j, n, sh, ex);
    let s1 = write(s, t, j, n);
    let s2 = write(s1, new, j, n);
    let r = share_link_step(s, t, new, j, n);
    lemma_write_struct(s, t, j, n);
    lemma_write_refs(s, t, j, n, new);
    assert(at(lv, j, n, new) == 0 && at(lv, j, c, new) == 0);
    assert((s1.lvl)(new) == lv && (s1.tab)(new)[j] == 0);
    assert(refs(s1, new) == refs(s, new));
    lemma_write_refs(s1, new, j, n, new);
    lemma_zero_uncounted(lv, j);
    assert(!counted(lv, j, 0u64));
    assert(rc(lv, j, 0u64, new) == 0);
    assert(at(lv, j, (s1.tab)(new)[j], new) == 0);
    assert(refs(s2, new) == refs(s1, new));
    lemma_refs_eq(s2, r, new);
    assert(refs(r, new) == refs(s, new));
}

/// Fill loop, the CAS on `t[j]` lost: `cow_put` returns the reference
/// `cow_share` took, so the state is unchanged and the loop retries.
pub proof fn lemma_fill_retry(s: St, f: u64, sh: Option<u32>)
    requires share_post((s.cnt)(f), sh), sh is Some,
    ensures put(setc(s, f, ((s.cnt)(f) + 1) as u32), f) == s,
{
    let s1 = setc(s, f, ((s.cnt)(f) + 1) as u32);
    let r = put(s1, f);
    assert(r.cnt =~= s.cnt);
    assert(r == s);
}

} // verus!
