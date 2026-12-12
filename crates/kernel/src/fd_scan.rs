//! Lowest-free FD search. Each call to `inspect` observes one slot, including
//! the successful probe. The count is discarded by the production allocator.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires i < slots.len(), *old(examined) < usize::MAX,
    ensures r == slots@[i as int].is_none(), *final(examined) == *old(examined) + 1,
))]
#[inline]
fn inspect<T>(slots: &[Option<T>], i: usize, examined: &mut usize) -> bool {
    *examined += 1;
    slots[i].is_none()
}

/// With FdTable's occupied-prefix hint, exhaustion means the entire table
/// is full. Installing the result preserves that invariant at fd + 1.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (lo <= slots.len() && (forall|j: int| 0 <= j < lo ==> (#[trigger] slots@[j]).is_some()))
        ==> match r.0 {
            Some(fd) => fd + 1 <= slots.len() && slots@[fd as int].is_none()
                && (forall|entry: T, j: int| 0 <= j < fd + 1 ==>
                    (#[trigger] slots@.update(fd as int, Some(entry))[j]).is_some()),
            None => forall|j: int| 0 <= j < slots.len() ==> (#[trigger] slots@[j]).is_some(),
        },
        match r.0 {
            Some(fd) => lo <= fd < slots.len() && slots@[fd as int].is_none()
                && (forall|j: int| lo <= j < fd ==> (#[trigger] slots@[j]).is_some())
                && r.1 == fd - lo + 1,
            None => (forall|j: int| lo <= j < slots.len() ==> (#[trigger] slots@[j]).is_some())
                && r.1 == (if lo < slots.len() { slots.len() - lo } else { 0 }),
        },
))]
pub(crate) fn first_free_from<T>(slots: &[Option<T>], lo: usize) -> (Option<usize>, usize) {
    let (mut i, mut examined) = (lo, 0);
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant lo <= i, i == lo || i <= slots.len(), examined == i - lo,
            forall|j: int| lo <= j < i ==> (#[trigger] slots@[j]).is_some(),
        decreases slots.len() - i,
    ))]
    while i < slots.len() {
        if inspect(slots, i, &mut examined) {
            return (Some(i), examined);
        }
        i += 1;
    }
    (None, examined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fd_scan_counts_only_probed_suffix() {
        let slots = [None, Some(1), Some(2), None, Some(4)];
        for (lo, want) in [
            (0, (Some(0), 1)),
            (1, (Some(3), 3)),
            (4, (None, 1)),
            (5, (None, 0)),
            (usize::MAX, (None, 0)),
        ] {
            assert_eq!(first_free_from(&slots, lo), want);
        }
        assert_eq!(first_free_from::<u8>(&[], 0), (None, 0));
    }
}
