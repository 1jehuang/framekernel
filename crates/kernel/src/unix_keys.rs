//! AF_UNIX registry keys (`linux_abi::unix_sys`). Verus
//! (`crates/kernel/verus/unix_keys.rs`) proves, for names of ANY length:
//! [`abstract_key`] is injective in `(ns, name)`, so no two namespaces
//! (tenants) share an abstract name, and no abstract key equals any
//! path-socket [`inode_key`]. Distinct inode IDs also have distinct keys.

#[cfg(not(verus_keep_ghost))]
use alloc::vec::Vec;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Byte `i` of `x`, little-endian.
pub open spec fn le_byte(x: u64, i: int) -> u8 {
    ((x >> ((8 * i) as u64)) & 0xff) as u8
}

pub open spec fn le8(x: u64) -> Seq<u8> {
    Seq::new(8, |i: int| le_byte(x, i))
}

pub open spec fn abstract_key_spec(ns: u64, name: Seq<u8>) -> Seq<u8> {
    seq![2u8] + le8(ns) + name
}

pub open spec fn inode_key_spec(id: u64) -> Seq<u8> {
    seq![1u8] + le8(id)
}

proof fn lemma_le8_injective(x: u64, y: u64)
    requires le8(x) =~= le8(y),
    ensures x == y,
{
    assert(le8(x)[0] == le8(y)[0] && le8(x)[1] == le8(y)[1] && le8(x)[2] == le8(y)[2]
        && le8(x)[3] == le8(y)[3] && le8(x)[4] == le8(y)[4] && le8(x)[5] == le8(y)[5]
        && le8(x)[6] == le8(y)[6] && le8(x)[7] == le8(y)[7]);
    assert(x == y) by (bit_vector)
        requires
            ((x >> 0u64) & 0xff) as u8 == ((y >> 0u64) & 0xff) as u8,
            ((x >> 8u64) & 0xff) as u8 == ((y >> 8u64) & 0xff) as u8,
            ((x >> 16u64) & 0xff) as u8 == ((y >> 16u64) & 0xff) as u8,
            ((x >> 24u64) & 0xff) as u8 == ((y >> 24u64) & 0xff) as u8,
            ((x >> 32u64) & 0xff) as u8 == ((y >> 32u64) & 0xff) as u8,
            ((x >> 40u64) & 0xff) as u8 == ((y >> 40u64) & 0xff) as u8,
            ((x >> 48u64) & 0xff) as u8 == ((y >> 48u64) & 0xff) as u8,
            ((x >> 56u64) & 0xff) as u8 == ((y >> 56u64) & 0xff) as u8;
}

/// Abstract keys are injective in `(ns, name)` for names of any length.
pub proof fn lemma_abstract_key_injective(n1: u64, a: Seq<u8>, n2: u64, b: Seq<u8>)
    requires abstract_key_spec(n1, a) =~= abstract_key_spec(n2, b),
    ensures n1 == n2, a =~= b,
{
    let (ka, kb) = (abstract_key_spec(n1, a), abstract_key_spec(n2, b));
    assert(ka.len() == kb.len());
    assert(le8(n1) =~= ka.subrange(1, 9));
    assert(le8(n2) =~= kb.subrange(1, 9));
    lemma_le8_injective(n1, n2);
    assert(a =~= ka.subrange(9, ka.len() as int));
    assert(b =~= kb.subrange(9, kb.len() as int));
}

/// Path sockets with distinct inode IDs cannot alias in the registry.
pub proof fn lemma_inode_key_injective(x: u64, y: u64)
    requires inode_key_spec(x) =~= inode_key_spec(y),
    ensures x == y,
{
    assert(le8(x) =~= inode_key_spec(x).subrange(1, 9));
    assert(le8(y) =~= inode_key_spec(y).subrange(1, 9));
    lemma_le8_injective(x, y);
}

/// Abstract and path-socket keys never collide (tags 2 vs 1).
pub proof fn lemma_abstract_not_inode(ns: u64, name: Seq<u8>, id: u64)
    ensures abstract_key_spec(ns, name) != inode_key_spec(id),
{
    assert(abstract_key_spec(ns, name)[0] != inode_key_spec(id)[0]);
}

} // verus!

/// Append the 8 little-endian bytes of `x`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures final(k)@ =~= old(k)@ + le8(x),
))]
fn push_le8(k: &mut Vec<u8>, x: u64) {
    let start = k.len();
    let mut i: u64 = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= 8,
            k.len() == start + i,
            start == old(k).len(),
            k@.subrange(0, start as int) =~= old(k)@,
            forall|j: int| 0 <= j < i ==> #[trigger] k@[start + j] == le_byte(x, j),
        decreases 8 - i,
    ))]
    while i < 8 {
        k.push(((x >> (8 * i)) & 0xff) as u8);
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|j: int| 0 <= j < start implies k@[j] == old(k)@[j] by {
            assert(k@.subrange(0, start as int)[j] == k@[j]);
        }
        assert forall|j: int| start <= j < k@.len() implies k@[j] == le_byte(x, j - start) by {
            assert(k@[start + (j - start)] == le_byte(x, j - start));
        }
        assert(k@ =~= old(k)@ + le8(x));
    }
}

/// Append `name`.
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures final(k)@ =~= old(k)@ + name@,
))]
fn push_all(k: &mut Vec<u8>, name: &[u8]) {
    let start = k.len();
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= name.len(),
            k.len() == start + i,
            start == old(k).len(),
            k@.subrange(0, start as int) =~= old(k)@,
            forall|j: int| 0 <= j < i ==> #[trigger] k@[start + j] == name@[j],
        decreases name.len() - i,
    ))]
    while i < name.len() {
        k.push(name[i]);
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|j: int| 0 <= j < start implies k@[j] == old(k)@[j] by {
            assert(k@.subrange(0, start as int)[j] == k@[j]);
        }
        assert forall|j: int| start <= j < k@.len() implies k@[j] == name@[j - start] by {
            assert(k@[start + (j - start)] == name@[j - start]);
        }
        assert(k@ =~= old(k)@ + name@);
    }
}

/// Registry key of abstract name `name` (leading NUL included) in
/// namespace `ns`: tag 2, the namespace, then the name.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r@ =~= abstract_key_spec(ns, name@),
))]
pub fn abstract_key(ns: u64, name: &[u8]) -> Vec<u8> {
    let mut k = Vec::new();
    k.push(2u8);
    push_le8(&mut k, ns);
    push_all(&mut k, name);
    k
}

/// Registry key of the path socket whose `S_IFSOCK` inode names `id`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r@ =~= inode_key_spec(id),
))]
pub fn inode_key(id: u64) -> Vec<u8> {
    let mut k = Vec::new();
    k.push(1u8);
    push_le8(&mut k, id);
    k
}

#[cfg(test)]
mod tests {
    use super::{abstract_key, inode_key};

    #[test]
    fn keys_match_layout() {
        let mut want = alloc::vec![2u8];
        want.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        want.extend_from_slice(b"\0x");
        assert_eq!(abstract_key(0x0102_0304_0506_0708, b"\0x"), want);
        let mut want = alloc::vec![1u8];
        want.extend_from_slice(&7u64.to_le_bytes());
        assert_eq!(inode_key(7), want);
    }
}
