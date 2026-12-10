//! K-b3 ghost work counter of `VfsState::rollback_counted`.
//!
//! The rollback charges its work only through [`Tally`]: one unit per
//! snapshot orphan ([`Tally::step`]) and one unit per re-homing probe
//! ([`Tally::rehome`]), and every call raises the bound by exactly what it
//! may spend (1, or the candidate count `n`). Verus (root
//! `crates/kernel/verus/rollback_cost.rs`) proves, for every probe oracle:
//! `work <= bound` (type invariant), the work of `rehome` equals the probes
//! it makes (`<= n`, the index of the first hit plus one, or `n`), each
//! probe is a distinct candidate in order, and the result is the first hit.
//! So `work <= |snapshot orphans| + sum over held fds of n_fd`, with no
//! term in workspace bytes or file count. The caller's `n_fd` is
//! `2 + |names(ino)| + |paths_of(ino)|`, and `paths_of(ino)` is exactly the
//! paths `ByPath` numbers `ino` (Verus, `by_path.rs`: the reverse index is
//! the inverse of the forward map after any edit history; std `BTreeMap`
//! glue trusted).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A candidate test with a ghost call counter and an oracle for its answers
/// (the answer to call `c` on candidate `i` is `oracle()(c, i)`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Probe {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn calls(&self) -> nat;
        uninterp spec fn oracle(&self) -> spec_fn(nat, usize) -> bool;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).calls() == old(self).calls() + 1,
        final(self).oracle() == old(self).oracle(),
        r == (old(self).oracle())(old(self).calls(), i),
    ))]
    fn probe(&mut self, i: usize) -> bool;
}

/// Rollback work and its bound (`work <= bound` by type invariant).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Default)]
pub(crate) struct Tally {
    work: usize,
    bound: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
/// Candidate `j` of a search starting at call `c` was probed and rejected.
pub open spec fn missed(o: spec_fn(nat, usize) -> bool, c: nat, j: nat) -> bool {
    !o((c + j) as nat, j as usize)
}

impl Tally {
    pub closed spec fn w(self) -> nat { self.work as nat }
    pub closed spec fn b(self) -> nat { self.bound as nat }

    #[verifier::type_invariant]
    spec fn inv(self) -> bool { self.work <= self.bound }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Tally {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.w() == 0, r.b() == 0))]
    pub(crate) fn new() -> Tally {
        Tally { work: 0, bound: 0 }
    }

    /// The work so far: never above the bound.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.w(), r <= self.b()))]
    pub(crate) fn work(&self) -> usize {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(self); }
        self.work
    }

    /// One unit of work with one unit of bound (saturating at `usize::MAX`).
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        old(self).b() < usize::MAX ==> final(self).w() == old(self).w() + 1
            && final(self).b() == old(self).b() + 1,
    ))]
    pub(crate) fn step(&mut self) {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(&*self); }
        if self.bound < usize::MAX {
            self.bound += 1;
            self.work += 1;
        }
    }

    /// First candidate in `0..n` that `p` accepts, probing in order and
    /// stopping at the first hit. Adds the probes made to the work and `n`
    /// to the bound (saturating; exact while `bound + n` fits).
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        ({
            let k: nat = match r { Some(i) => i as nat + 1, None => n as nat };
            &&& final(p).calls() == old(p).calls() + k
            &&& k <= n
            &&& old(self).b() + n <= usize::MAX ==> final(self).w() == old(self).w() + k
                && final(self).b() == old(self).b() + n
        }),
        final(p).oracle() == old(p).oracle(),
        forall|j: nat| j < (match r { Some(i) => i as nat, None => n as nat })
            ==> #[trigger] missed(old(p).oracle(), old(p).calls(), j),
        r matches Some(i) ==> i < n && (old(p).oracle())((old(p).calls() + i) as nat, i),
    ))]
    pub(crate) fn rehome<P: Probe>(&mut self, n: usize, p: &mut P) -> Option<usize> {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(&*self); }
        let fits = n <= usize::MAX - self.bound;
        let w0 = self.work;
        self.bound = if fits { self.bound + n } else { usize::MAX };
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant
            i <= n, self.work <= self.bound, w0 == old(self).w(), w0 <= old(self).b(),
            fits == (old(self).b() + n <= usize::MAX),
            fits ==> self.bound == old(self).b() + n && self.work == w0 + i,
            !fits ==> self.bound == usize::MAX,
            p.calls() == old(p).calls() + i, p.oracle() == old(p).oracle(),
            forall|j: nat| j < i ==> #[trigger] missed(old(p).oracle(), old(p).calls(), j),
            decreases n - i,
        ))]
        while i < n {
            let hit = p.probe(i);
            if self.work < self.bound {
                self.work = self.work + 1;
            }
            if hit {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Hits<'a>(&'a [bool], usize);
    impl Probe for Hits<'_> {
        fn probe(&mut self, i: usize) -> bool {
            self.1 += 1;
            self.0[i]
        }
    }

    #[test]
    fn rehome_counts_probes_up_to_first_hit() {
        let mut t = Tally::new();
        t.step();
        let mut p = Hits(&[false, false, true, true], 0);
        assert_eq!(t.rehome(4, &mut p), Some(2));
        assert_eq!((p.1, t.work(), t.bound), (3, 4, 5));
        let mut q = Hits(&[false, false], 0);
        assert_eq!(t.rehome(2, &mut q), None);
        assert_eq!((q.1, t.work(), t.bound), (2, 6, 7));
    }
}
