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
//! Not yet proved here (open): that the building steps (`share_tree` link,
//! `populate_slot` alias/copy, root allocation, `cow_fault`) preserve
//! [`inv`]; `fork_plan` still trusts that half.
//!
//! Trusted (not proved here): that `paging::fork_tree` performs exactly
//! these steps, in this order, per entry (its loops are the walker's; the
//! per-entry decisions are the production functions). Concurrency: the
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

} // verus!
