//! cgroup v2 `cgroup.procs` / `cgroup.threads` membership of the reader's
//! cgroup (`linux_abi::tasks::cgroup_members` builds the records and calls
//! [`collect`]).
//!
//! Input: one [`Rec`] per live thread of every process the scheduler knows
//! (current, parked, running on another CPU), each tagged with its process.
//! Verus (`crates/kernel/verus/cgroup_members.rs`) proves for every input:
//! - `procs` lists exactly the vpid of each visible process's main-thread
//!   record, in input order; `threads` lists exactly the tid of each visible
//!   record, in input order;
//! - visible = same pid namespace as the reader and not a zombie (the
//!   reader itself always counts): another namespace or a reaped/exited
//!   process is never listed, in either file;
//! - every visible main record contributes to both files. Every listed thread
//!   belongs to a listed process when each record has a matching leader
//!   with consistent process metadata.
//!
//! fork adds a process (main record), exit makes it a zombie (gone from
//! both files at once), migrate (a task moving CPUs: parked <-> running)
//! only changes which source supplies the same records, so the result is
//! unchanged as long as every source supplies all of a process's threads.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
use alloc::vec::Vec;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn visible_spec(ns: u64, me: i64, r: Rec) -> bool {
    r.ns == ns && (r.pid == me || !r.zombie)
}

pub open spec fn is_main(r: Rec) -> bool {
    r.tid == r.pid
}

pub open spec fn procs_spec(ns: u64, me: i64, recs: Seq<Rec>) -> Seq<i64>
    decreases recs.len(),
{
    if recs.len() == 0 {
        Seq::empty()
    } else {
        let p = procs_spec(ns, me, recs.drop_last());
        let r = recs.last();
        if visible_spec(ns, me, r) && is_main(r) { p.push(r.vpid) } else { p }
    }
}

pub open spec fn threads_spec(ns: u64, me: i64, recs: Seq<Rec>) -> Seq<i64>
    decreases recs.len(),
{
    if recs.len() == 0 {
        Seq::empty()
    } else {
        let p = threads_spec(ns, me, recs.drop_last());
        let r = recs.last();
        if visible_spec(ns, me, r) { p.push(r.tid) } else { p }
    }
}

/// `v` is the vpid of a visible main-thread record.
pub open spec fn listed_proc(ns: u64, me: i64, recs: Seq<Rec>, v: i64) -> bool {
    exists|i: int| 0 <= i < recs.len() && visible_spec(ns, me, #[trigger] recs[i])
        && is_main(recs[i]) && recs[i].vpid == v
}

/// `t` is the tid of a visible record.
pub open spec fn listed_thread(ns: u64, me: i64, recs: Seq<Rec>, t: i64) -> bool {
    exists|i: int| 0 <= i < recs.len() && visible_spec(ns, me, #[trigger] recs[i])
        && recs[i].tid == t
}

/// Every listed id comes from a visible record (no other namespace, no zombie).
pub proof fn lemma_only_visible(ns: u64, me: i64, recs: Seq<Rec>)
    ensures
        forall|j: int| 0 <= j < procs_spec(ns, me, recs).len() ==>
            listed_proc(ns, me, recs, #[trigger] procs_spec(ns, me, recs)[j]),
        forall|j: int| 0 <= j < threads_spec(ns, me, recs).len() ==>
            listed_thread(ns, me, recs, #[trigger] threads_spec(ns, me, recs)[j]),
    decreases recs.len(),
{
    if recs.len() > 0 {
        let p = recs.drop_last();
        lemma_only_visible(ns, me, p);
        let n = recs.len() - 1;
        assert forall|j: int| 0 <= j < procs_spec(ns, me, recs).len() implies
            listed_proc(ns, me, recs, #[trigger] procs_spec(ns, me, recs)[j]) by {
            if j < procs_spec(ns, me, p).len() {
                assert(listed_proc(ns, me, p, procs_spec(ns, me, p)[j]));
                let i = choose|i: int| 0 <= i < p.len() && visible_spec(ns, me, #[trigger] p[i])
                    && is_main(p[i]) && p[i].vpid == procs_spec(ns, me, p)[j];
                assert(recs[i] == p[i]);
            } else {
                assert(recs[n] == recs.last());
            }
        }
        assert forall|j: int| 0 <= j < threads_spec(ns, me, recs).len() implies
            listed_thread(ns, me, recs, #[trigger] threads_spec(ns, me, recs)[j]) by {
            if j < threads_spec(ns, me, p).len() {
                assert(listed_thread(ns, me, p, threads_spec(ns, me, p)[j]));
                let i = choose|i: int| 0 <= i < p.len() && visible_spec(ns, me, #[trigger] p[i])
                    && p[i].tid == threads_spec(ns, me, p)[j];
                assert(recs[i] == p[i]);
            } else {
                assert(recs[n] == recs.last());
            }
        }
    }
}

/// Completeness: every visible record is listed (main ones in both files).
pub proof fn lemma_complete(ns: u64, me: i64, recs: Seq<Rec>, i: int)
    requires 0 <= i < recs.len(), visible_spec(ns, me, recs[i]),
    ensures
        threads_spec(ns, me, recs).contains(recs[i].tid),
        is_main(recs[i]) ==> procs_spec(ns, me, recs).contains(recs[i].vpid),
    decreases recs.len(),
{
    let p = recs.drop_last();
    if i < recs.len() - 1 {
        assert(p[i] == recs[i]);
        lemma_complete(ns, me, p, i);
        let t = threads_spec(ns, me, p);
        let w = choose|k: int| 0 <= k < t.len() && t[k] == recs[i].tid;
        assert(threads_spec(ns, me, recs)[w] == recs[i].tid);
        if is_main(recs[i]) {
            let q = procs_spec(ns, me, p);
            let w2 = choose|k: int| 0 <= k < q.len() && q[k] == recs[i].vpid;
            assert(procs_spec(ns, me, recs)[w2] == recs[i].vpid);
        }
    } else {
        assert(recs[i] == recs.last());
        let t = threads_spec(ns, me, recs);
        assert(t[t.len() - 1] == recs[i].tid);
        if is_main(recs[i]) {
            let q = procs_spec(ns, me, recs);
            assert(q[q.len() - 1] == recs[i].vpid);
        }
    }
}

/// A visible worker and its matching leader may occur in either order.
/// Process metadata must agree, but the global pid need not equal the vpid.
pub proof fn lemma_thread_owner(ns: u64, me: i64, recs: Seq<Rec>, i: int, k: int)
    requires
        0 <= i < recs.len(), 0 <= k < recs.len(),
        visible_spec(ns, me, recs[i]), is_main(recs[k]),
        recs[k].pid == recs[i].pid, recs[k].ns == recs[i].ns,
        recs[k].vpid == recs[i].vpid, recs[k].zombie == recs[i].zombie,
    ensures
        threads_spec(ns, me, recs).contains(recs[i].tid),
        procs_spec(ns, me, recs).contains(recs[i].vpid),
        threads_spec(ns, me, recs).contains(recs[i].pid),
{
    lemma_complete(ns, me, recs, i);
    lemma_complete(ns, me, recs, k);
}

/// A visible leader contributes to both files.
pub proof fn lemma_procs_iff_main_thread(ns: u64, me: i64, recs: Seq<Rec>, i: int)
    requires 0 <= i < recs.len(), is_main(recs[i]),
    ensures
        visible_spec(ns, me, recs[i]) ==> procs_spec(ns, me, recs).contains(recs[i].vpid)
            && threads_spec(ns, me, recs).contains(recs[i].tid),
{
    if visible_spec(ns, me, recs[i]) {
        lemma_complete(ns, me, recs, i);
    }
}

} // verus!

/// One thread of one process, as the scheduler sees it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug)]
pub struct Rec {
    /// pid namespace of the process.
    pub ns: u64,
    /// Global pid of the process.
    pub pid: i64,
    /// pid as seen in its namespace (`cgroup.procs` entry).
    pub vpid: i64,
    /// Thread id (`cgroup.threads` entry); `tid == pid` for the main thread.
    pub tid: i64,
    /// The process is a zombie (exited, not yet reaped).
    pub zombie: bool,
}

/// Listed to a reader in namespace `ns` whose own pid is `me`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(b =>
    ensures b == visible_spec(ns, me, r),
))]
pub fn visible(ns: u64, me: i64, r: Rec) -> bool {
    ns == r.ns && (me == r.pid || !r.zombie)
}

/// `(cgroup.procs, cgroup.threads)` of `recs` for the reader (unsorted;
/// callers sort and dedup for display).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0@ == procs_spec(ns, me, recs@),
        r.1@ == threads_spec(ns, me, recs@),
))]
pub fn collect(ns: u64, me: i64, recs: &[Rec]) -> (Vec<i64>, Vec<i64>) {
    let mut procs = Vec::new();
    let mut threads = Vec::new();
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= recs.len(),
            procs@ == procs_spec(ns, me, recs@.subrange(0, i as int)),
            threads@ == threads_spec(ns, me, recs@.subrange(0, i as int)),
        decreases recs.len() - i,
    ))]
    while i < recs.len() {
        let r = recs[i];
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(recs@.subrange(0, i as int + 1).drop_last() == recs@.subrange(0, i as int));
        }
        if visible(ns, me, r) {
            if r.tid == r.pid {
                procs.push(r.vpid);
            }
            threads.push(r.tid);
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(recs@.subrange(0, recs.len() as int) == recs@);
    }
    (procs, threads)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(ns: u64, pid: i64, tid: i64, zombie: bool) -> Rec {
        Rec {
            ns,
            pid,
            vpid: pid + 1000,
            tid,
            zombie,
        }
    }

    #[test]
    fn fork_exit_thread_and_namespace() {
        let recs = [
            r(1, 5, 5, false),  // reader, main
            r(1, 5, 9, false),  // reader's second thread
            r(1, 6, 6, false),  // live child (fork)
            r(1, 6, 11, false), // child's thread (running on another CPU)
            r(1, 7, 7, true),   // exited child: zombie
            r(2, 8, 8, false),  // other tenant namespace
        ];
        let (p, t) = collect(1, 5, &recs);
        assert_eq!(p, [1005, 1006]);
        assert_eq!(t, [5, 9, 6, 11]);
        // The reader is listed even while marked exiting.
        let (p, _) = collect(1, 5, &[r(1, 5, 5, true)]);
        assert_eq!(p, [1005]);
    }
}
