//! Optional CAS owners retain the bounded cache policy. Mandatory writable
//! owners instead have one preallocated counter per allocator PFN, so cache
//! occupancy cannot affect admission after a charged frame has been issued.
use super::{RefErr, RefOp, RefStep, RefTable, step};
use crate::boot::PAGE_SIZE;

pub(crate) struct Registry<'a, const N: usize> {
    cache: RefTable<N>,
    base: u64,
    writable: &'a mut [u32],
    live: usize,
    aliases: u64,
}

impl<'a, const N: usize> Registry<'a, N> {
    pub(crate) const fn new() -> Self {
        Self {
            cache: RefTable::new(),
            base: 0,
            writable: &mut [],
            live: 0,
            aliases: 0,
        }
    }

    #[cfg(any(test, kani, target_os = "uefi", target_os = "none"))]
    pub(crate) fn install(&mut self, base: u64, counts: &'a mut [u32]) {
        assert!(self.writable.is_empty() && !counts.is_empty() && base.is_multiple_of(PAGE_SIZE));
        counts.fill(0);
        self.base = base;
        self.writable = counts;
    }

    fn index(&self, addr: u64) -> Option<usize> {
        if addr == 0 || !addr.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let i = usize::try_from(addr.checked_sub(self.base)? / PAGE_SIZE).ok()?;
        (i < self.writable.len()).then_some(i)
    }

    pub(crate) fn register(&mut self, addr: u64) -> bool {
        if self.index(addr).is_some_and(|i| self.writable[i] != 0) {
            return false;
        }
        self.cache.register(addr)
    }

    pub(crate) fn register_shm(&mut self, addr: u64) -> bool {
        let Some(i) = self.index(addr) else {
            return false;
        };
        if self.writable[i] != 0 || self.cache.count(addr) != 0 {
            return false;
        }
        self.writable[i] = 1;
        self.live += 1;
        true
    }

    pub(crate) fn count(&self, addr: u64) -> u32 {
        match self.index(addr).map(|i| self.writable[i]) {
            Some(n) if n != 0 => n,
            _ => self.cache.count(addr),
        }
    }

    pub(crate) fn apply(&mut self, addr: u64, op: RefOp) -> Result<RefStep, RefErr> {
        let Some(i) = self.index(addr).filter(|&i| self.writable[i] != 0) else {
            return self.cache.apply(addr, op);
        };
        let result = step(self.writable[i], op)?;
        match result {
            RefStep::Keep(n) => {
                self.writable[i] = n;
                match op {
                    RefOp::Inc => self.aliases += 1,
                    RefOp::Dec => self.aliases -= 1,
                }
            }
            RefStep::Free => {
                self.writable[i] = 0;
                self.live -= 1;
            }
        }
        Ok(result)
    }

    pub(crate) fn len(&self) -> usize {
        self.cache.len() + self.live
    }
    pub(crate) fn extra_refs(&self) -> u64 {
        self.cache.extra_refs() + self.aliases
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_cache_cannot_starve_writable_owners() {
        let mut counts = [42; 32];
        let mut r = Registry::<8>::new();
        r.install(PAGE_SIZE, &mut counts);
        for i in 1..=6 {
            assert!(r.register(i * PAGE_SIZE));
            assert_eq!(r.apply(i * PAGE_SIZE, RefOp::Inc), Ok(RefStep::Keep(2)));
            assert!(!r.register_shm(i * PAGE_SIZE));
        }
        assert!(!r.register(7 * PAGE_SIZE));
        for i in 7..=32 {
            let a = i * PAGE_SIZE;
            assert!(r.register_shm(a));
            assert!(!r.register_shm(a));
            assert!(!r.register(a));
            assert_eq!(r.apply(a, RefOp::Inc), Ok(RefStep::Keep(2)));
        }
        assert_eq!((r.len(), r.extra_refs()), (32, 32));
        for a in [0, 7 * PAGE_SIZE + 1, 33 * PAGE_SIZE] {
            assert!(!r.register_shm(a));
        }
        for i in (1..=32).rev() {
            let a = i * PAGE_SIZE;
            assert_eq!(r.apply(a, RefOp::Dec), Ok(RefStep::Keep(1)));
            assert_eq!(r.count(a), 1);
            assert_eq!(r.apply(a, RefOp::Dec), Ok(RefStep::Free));
            assert_eq!(r.apply(a, RefOp::Dec), Err(RefErr::Untracked));
        }
        assert_eq!((r.len(), r.extra_refs()), (0, 0));
        assert!(r.register_shm(PAGE_SIZE));
        assert!(!r.register(PAGE_SIZE));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn registry_index_matches_representable_pages() {
        let base: u64 = kani::any();
        kani::assume(base.is_multiple_of(PAGE_SIZE));
        let addr: u64 = kani::any();
        let mut counts = [0; 4];
        let mut r = Registry::<4>::new();
        r.install(base, &mut counts);
        // Enumerate representable page starts rather than repeating index's
        // subtraction and division. A range near u64::MAX must not wrap.
        let mut expected = None;
        for i in 0..4 {
            if addr != 0 && base.checked_add(i as u64 * PAGE_SIZE) == Some(addr) {
                expected = Some(i);
            }
        }
        assert_eq!(r.index(addr), expected);
        assert_eq!(r.register_shm(addr), expected.is_some());
        assert_eq!(r.len(), usize::from(expected.is_some()));
        for i in 0..4 {
            assert_eq!(r.writable[i], u32::from(expected == Some(i)));
        }
    }

    // Once a charged frame is issued, no occupancy pattern of the immutable
    // cache can deny its first writable owner. Neither class can steal a key.
    #[kani::proof]
    #[kani::unwind(8)]
    fn issued_frame_admitted_under_cache_pressure() {
        let mut counts = [0; 4];
        let mut r = Registry::<4>::new();
        r.install(PAGE_SIZE, &mut counts);
        let frame = kani::any::<usize>();
        kani::assume(frame < 4);
        let mask: u8 = kani::any();
        for i in 0..4 {
            if i != frame && mask & (1 << i) != 0 {
                assert!(r.register((1 + i as u64) * PAGE_SIZE));
            }
        }
        let addr = (1 + frame as u64) * PAGE_SIZE;
        let initial = (r.len(), r.extra_refs());
        assert!(r.register_shm(addr));
        assert!(!r.register(addr));
        assert!(!r.register_shm(addr));
        assert_eq!(r.apply(addr, RefOp::Inc), Ok(RefStep::Keep(2)));
        assert_eq!((r.len(), r.extra_refs()), (initial.0 + 1, initial.1 + 1));
        assert_eq!(r.apply(addr, RefOp::Dec), Ok(RefStep::Keep(1)));
        assert_eq!(r.apply(addr, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!(r.apply(addr, RefOp::Dec), Err(RefErr::Untracked));
        assert_eq!((r.len(), r.extra_refs()), initial);
        // A released PFN is available to the other class if the cache has
        // room. A full cache must refuse without resurrecting the old owner.
        let cached = r.register(addr);
        assert_eq!(cached, initial.0 < 3); // three-quarter limit for N=4
        if cached {
            assert!(!r.register_shm(addr));
            assert_eq!(r.apply(addr, RefOp::Dec), Ok(RefStep::Free));
        }
        assert!(r.register_shm(addr));
        assert_eq!(r.count(addr), 1);
        assert_eq!(r.apply(addr, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!((r.len(), r.extra_refs()), initial);
        for i in 0..4 {
            let cached = i != frame && mask & (1 << i) != 0;
            assert_eq!(r.count((1 + i as u64) * PAGE_SIZE), u32::from(cached));
        }
    }
}
