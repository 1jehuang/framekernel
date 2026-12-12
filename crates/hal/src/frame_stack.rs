//! Pure core of the frame allocator's recycled-frame stack
//! ([`crate::mm::FrameAllocator`] stack-only mode, before the bitmap is
//! enabled): `stack[..len]` holds the recycled (free) frame addresses.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/frame_stack.rs`).
//!
//! Proved for any capacity and any history (FA-1, refinement of
//! `frame_spec::{alloc, free_private}`), assuming the stack starts with
//! distinct entries (it starts empty):
//! - the stack never holds a frame twice ([`distinct`] is preserved);
//! - [`push`] refuses a frame already on the stack (double free) and a full
//!   stack without any change, otherwise adds exactly that frame;
//! - [`pop`] issues a frame that was free and that is no longer free
//!   afterwards, and removes nothing else, so a frame is never issued twice
//!   without an intervening free.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Entries `s[..len]` are pairwise distinct.
pub open spec fn distinct(s: Seq<u64>, len: int) -> bool {
    forall|i: int, j: int| 0 <= i < j < len ==> s[i] != s[j]
}

/// `a` is on the stack `s[..len]`.
pub open spec fn holds(s: Seq<u64>, len: int, a: u64) -> bool {
    exists|i: int| 0 <= i < len && s[i] == a
}

} // verus!

/// Whether `addr` is on the stack.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires len <= stack.len(),
    ensures r == holds(stack@, len as int, addr),
))]
pub fn contains(stack: &[u64], len: usize, addr: u64) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= len, len <= stack.len(),
            forall|k: int| 0 <= k < i ==> stack@[k] != addr,
        decreases len - i,
    ))]
    while i < len {
        if stack[i] == addr {
            return true;
        }
        i += 1;
    }
    false
}

/// Push a freed frame. `false` (nothing changed): already free (double
/// free) or the stack is full.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires *old(len) <= old(stack)@.len(), distinct(old(stack)@, *old(len) as int),
    ensures
        *final(len) <= final(stack)@.len(),
        distinct(final(stack)@, *final(len) as int),
        r == (!holds(old(stack)@, *old(len) as int, addr) && *old(len) < old(stack)@.len()),
        r ==> *final(len) == *old(len) + 1,
        // Preserve LIFO order and leave even inactive slots untouched.
        r ==> final(stack)@ == old(stack)@.update(*old(len) as int, addr),
        !r ==> final(stack)@ == old(stack)@ && *final(len) == *old(len),
        forall|a: u64| holds(final(stack)@, *final(len) as int, a)
            <==> (holds(old(stack)@, *old(len) as int, a) || (r && a == addr)),
))]
pub fn push(stack: &mut [u64], len: &mut usize, addr: u64) -> bool {
    if contains(stack, *len, addr) || *len == stack.len() {
        return false;
    }
    let n = *len;
    stack[n] = addr;
    *len = n + 1;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|a: u64| holds(stack@, *len as int, a)
            <==> (holds(old(stack)@, *old(len) as int, a) || a == addr) by {
            if holds(old(stack)@, *old(len) as int, a) {
                let i = choose|i: int| 0 <= i < n && old(stack)@[i] == a;
                assert(stack@[i] == a);
            }
            if a == addr { assert(stack@[n as int] == a); }
        }
    }
    true
}

/// Pop a free frame to issue. `None` iff the stack is empty.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires *old(len) <= stack@.len(), distinct(stack@, *old(len) as int),
    ensures
        distinct(stack@, *final(len) as int),
        match r {
            None => *old(len) == 0 && *final(len) == 0,
            Some(a) => *final(len) + 1 == *old(len)
                && a == stack@[*old(len) as int - 1]
                && holds(stack@, *old(len) as int, a)
                && !holds(stack@, *final(len) as int, a)
                && forall|b: u64| b != a ==> (holds(stack@, *final(len) as int, b)
                    <==> holds(stack@, *old(len) as int, b)),
        },
))]
pub fn pop(stack: &[u64], len: &mut usize) -> Option<u64> {
    if *len == 0 {
        return None;
    }
    let n = *len - 1;
    *len = n;
    let a = stack[n];
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(holds(stack@, n as int + 1, a));
        assert(!holds(stack@, n as int, a)) by {
            if holds(stack@, n as int, a) {
                let i = choose|i: int| 0 <= i < n && stack@[i] == a;
                assert(stack@[i] != stack@[n as int]);
            }
        }
        assert forall|b: u64| b != a implies (holds(stack@, n as int, b)
            <==> holds(stack@, n as int + 1, b)) by {
            if holds(stack@, n as int + 1, b) {
                let i = choose|i: int| 0 <= i < n + 1 && stack@[i] == b;
                assert(i != n);
            }
        }
    }
    Some(a)
}
