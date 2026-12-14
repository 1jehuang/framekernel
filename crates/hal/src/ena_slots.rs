//! ENA ring/doorbell geometry for `ena.rs`.
//!
//! Verus (root `crates/hal/verus/ena_slots.rs`, every counter/offset): admin
//! slots are 64-byte aligned inside their 4 KiB frame, I/O slots of every
//! descriptor size the driver uses (<= 16 bytes) stay inside one 4 KiB frame
//! and are entry-aligned, `doorbell_offset_admitted` admits exactly the 4-byte
//! aligned registers in `0x1000..ENA_DOORBELL_WINDOW`, and every in-ring RX/TX
//! buffer index selects an owned buffer frame.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
global size_of usize == 8;
}

/// An all-ones MMIO result is ambiguous, never evidence of device progress.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_none() <==> status == u32::MAX,
    status != u32::MAX ==> r == Some(((status & mask) != 0) == set),
))]
pub(crate) fn status_match(status: u32, mask: u32, set: bool) -> Option<bool> {
    if status == u32::MAX {
        return None;
    }
    Some((status & mask != 0) == set)
}

/// Ordered MMIO adapter. No assumption of eventual readiness.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait StatusSource {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn calls(&self) -> nat;
        uninterp spec fn stream(&self) -> spec_fn(int) -> u32;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        final(self).calls() == old(self).calls() + 1,
        final(self).stream() == old(self).stream(),
        r == (old(self).stream())(old(self).calls() as int),
    ))]
    fn sample(&mut self) -> u32;
}

/// None means unavailable. Some(false) means the whole budget expired.
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    old(s).calls() <= final(s).calls() <= old(s).calls() + limit,
    final(s).stream() == old(s).stream(),
    forall|i:int| old(s).calls() <= i < final(s).calls()-1 ==>
        (#[trigger] (old(s).stream())(i)) != u32::MAX &&
        (((old(s).stream())(i) & mask) != 0) != set,
    if final(s).calls() > old(s).calls() && (old(s).stream())(final(s).calls()-1) == u32::MAX {
        r == None::<bool>
    } else if final(s).calls() > old(s).calls() &&
        (((old(s).stream())(final(s).calls()-1) & mask) != 0) == set {
        r == Some(true)
    } else {
        final(s).calls() == old(s).calls() + limit && r == Some(false)
    },
))]
pub(crate) fn poll<S: StatusSource>(s: &mut S, mask: u32, set: bool, limit: u32) -> Option<bool> {
    let mut n = 0u32;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        n <= limit, s.calls() == old(s).calls() + n,
        s.stream() == old(s).stream(),
        forall|i:int| old(s).calls() <= i < s.calls() ==>
            (#[trigger] (old(s).stream())(i)) != u32::MAX &&
            (((old(s).stream())(i) & mask) != 0) != set,
        decreases limit - n,
    ))]
    while n < limit {
        match status_match(s.sample(), mask, set) {
            None => return None,
            Some(true) => return Some(true),
            Some(false) => {}
        }
        n += 1;
        #[cfg(not(verus_keep_ghost))]
        #[cfg(not(kani))] // Kani does not model the x86 PAUSE hint.
        core::hint::spin_loop();
    }
    Some(false)
}

/// Once revoked, retain a probe frame until its slot and the TX ring are clear.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (!slot_owned && inflight == 0)))]
pub(crate) fn probe_tx_drained(slot_owned: bool, inflight: usize) -> bool {
    !slot_owned && inflight == 0
}

/// Transfer the exact revoked frame once, never on a fault alone. The caller
/// establishes successful IOMMU revocation before using this TX drain path.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        (!slot_owned && inflight == 0) ==> r == *old(frame) && final(frame).is_none(),
        (slot_owned || inflight != 0) ==> r.is_none() && *final(frame) == *old(frame),
))]
pub(crate) fn take_drained_probe<T>(
    frame: &mut Option<T>,
    slot_owned: bool,
    inflight: usize,
) -> Option<T> {
    if probe_tx_drained(slot_owned, inflight) {
        frame.take()
    } else {
        None
    }
}

/// Applies after reset acknowledgement or before descriptor publication.
/// A pinned page needs positive revocation evidence even after reset.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (!pinned || revoked)))]
pub(crate) fn frame_reusable(pinned: bool, revoked: bool) -> bool {
    !pinned || revoked
}

/// Retirement gate for `Ena::drop`: the driver closes submission (`&mut self`)
/// and DMA frames may be revoked and returned only if the device acknowledged
/// reset (H1, `dev_retire`). Otherwise every frame and pin is retained.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == reset_ok))]
pub(crate) fn retire_reclaims(reset_ok: bool) -> bool {
    use crate::dev_retire::{Ev, Phase, Retire, may_invalidate, step};
    let live = Retire {
        phase: Phase::Live,
        outstanding: 0,
    };
    let r = step(step(live, Ev::Stop), Ev::ResetAck { ok: reset_ok });
    may_invalidate(r)
}

/// Admin queue geometry (64-byte entries).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADMIN_ENTRY_SIZE: usize = 64;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADMIN_QUEUE_DEPTH: u16 = 32;

/// I/O ring depth (power of 2, free-running u16 counters are masked with depth-1).
/// 256 = Linux's ENA_MIN_RING_SIZE: smaller IO rings are untested by AWS's own
/// driver and are the leading suspect for c8a.metal's CREATE_SQ status 6.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ENA_RING_DEPTH: usize = 256;
/// Per-descriptor packet buffer size. MTU is forced to 1500 so frames fit one buffer.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_SIZE: usize = 2048;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUFS_PER_FRAME: usize = 4096 / BUF_SIZE;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const BUF_FRAMES: usize = ENA_RING_DEPTH / BUFS_PER_FRAME;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TX_DESC_SIZE: usize = 16;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TX_CDESC_SIZE: usize = 8;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RX_DESC_SIZE: usize = 16;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RX_CDESC_SIZE: usize = 16;

/// Size of the BAR0 window the HAL will write I/O doorbells into.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ENA_DOORBELL_WINDOW: usize = 0x4000;

/// Byte offset of admin slot `counter` inside its 4 KiB AQ/ACQ frame.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    ensures
        off % ADMIN_ENTRY_SIZE == 0,
        off + ADMIN_ENTRY_SIZE <= 4096,
))]
pub const fn admin_slot_offset(counter: u16) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! {
        let c = counter as usize;
        assert(c & 31usize <= 31) by (bit_vector);
    }
    ((counter as usize) & (ADMIN_QUEUE_DEPTH as usize - 1)) * ADMIN_ENTRY_SIZE
}

/// Admission for a device-reported doorbell register offset: 4-byte aligned, inside the
/// doorbell window and not one of the control registers below `0x1000`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (offset % 4 == 0 && offset >= 0x1000 && offset + 4 <= ENA_DOORBELL_WINDOW),
))]
pub const fn doorbell_offset_admitted(offset: usize) -> bool {
    offset.is_multiple_of(4) && offset >= 0x1000 && offset <= ENA_DOORBELL_WINDOW - 4
}

/// After window validation: TX/RX tails, TX/RX heads, TX/RX interrupt unmask.
/// Zero disables an optional register. Only the two identical unmask writes
/// may share an address; a queue counter must never alias another role.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ok => ensures
    ok == (forall|a: int, b: int| 0 <= a < 4 && a < b < 6 ==>
        d[a] == 0 || d[a] != d[b]),
))]
pub(crate) fn separate_doorbells(d: [u32; 6]) -> bool {
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        i <= 4,
        forall|a: int, b: int| 0 <= a < i && a < b < 6 ==> d[a] == 0 || d[a] != d[b],
        decreases 4 - i,
    ))]
    while i < 4 {
        let mut j = i + 1;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant
            i < 4, i < j <= 6,
            forall|b: int| i < b < j ==> d[i as int] == 0 || d[i as int] != d[b],
            decreases 6 - j,
        ))]
        while j < 6 {
            if d[i] != 0 && d[i] == d[j] {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// Byte offset of I/O ring slot `counter` for `entry` sized descriptors (`depth` entries).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(off =>
    requires
        1 <= entry <= 16,
    ensures
        off % entry == 0,
        off + entry <= 4096,
))]
pub const fn io_slot_offset(counter: u16, entry: usize) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! {
        let c = counter as usize;
        let i = c & 255usize;
        assert(i <= 255) by (bit_vector) requires i == c & 255usize;
        let (ii, e) = (i as int, entry as int);
        assert(ii * e + e <= 4096) by (nonlinear_arith)
            requires 0 <= ii <= 255, 1 <= e <= 16;
        vstd::arithmetic::div_mod::lemma_mod_multiples_basic(ii, e);
    }
    ((counter as usize) & (ENA_RING_DEPTH - 1)) * entry
}

#[cfg(verus_keep_ghost)]
verus! {
/// Every in-ring buffer index (`req_id < ENA_RING_DEPTH`, the driver's bounds
/// check) selects an owned buffer frame and a buffer inside that frame.
pub proof fn lemma_buf_index_bounded(id: usize)
    requires id < ENA_RING_DEPTH,
    ensures
        id / BUFS_PER_FRAME < BUF_FRAMES,
        (id % BUFS_PER_FRAME) * BUF_SIZE + BUF_SIZE <= 4096,
{
}
}

/// Device-ownership bit for ring slot `id` (`id < ENA_RING_DEPTH`): word index
/// and mask into a `[u64; ENA_RING_DEPTH / 64]` map.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires id < ENA_RING_DEPTH,
    ensures r.0 < ENA_RING_DEPTH / 64, r.1 != 0,
))]
pub const fn owned_bit(id: usize) -> (usize, u64) {
    #[cfg(verus_keep_ghost)]
    proof! {
        let s = (id % 64) as u64;
        assert(s < 64);
        assert((1u64 << s) != 0) by (bit_vector) requires s < 64;
    }
    (id / 64, 1u64 << (id % 64) as u64)
}

/// Distrust gate for one ENA RX completion. Accepts `Some(len)` only for a
/// single-descriptor frame whose `req_id` is in the ring and currently owned
/// by the device (posted, not yet completed, so no double completion), with a
/// length that is non-zero and fits both the posted buffer and `cap`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Some(n) ==> first && last && owned && (id as usize) < ENA_RING_DEPTH
            && 0 < n && n <= BUF_SIZE && n <= cap && n == len as usize,
))]
pub const fn rx_accept(
    first: bool,
    last: bool,
    id: u16,
    len: u16,
    cap: usize,
    owned: bool,
) -> Option<usize> {
    let n = len as usize;
    if first
        && last
        && owned
        && (id as usize) < ENA_RING_DEPTH
        && n > 0
        && n <= BUF_SIZE
        && n <= cap
    {
        Some(n)
    } else {
        None
    }
}

/// Distrust gate for one ENA TX completion: `req_id` must name an in-ring
/// slot the device currently owns (in flight, not yet completed).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r <==> owned && (id as usize) < ENA_RING_DEPTH,
))]
pub const fn tx_accept(id: u16, owned: bool) -> bool {
    owned && (id as usize) < ENA_RING_DEPTH
}

/// Every attempt consumes budget, even when the device returns a stray ID.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() <==> (remaining > 0 && inflight > 0),
    r.is_some() ==> r.unwrap() + 1 == remaining,
))]
pub(crate) fn tx_poll_budget(remaining: usize, inflight: usize) -> Option<usize> {
    if remaining == 0 || inflight == 0 {
        return None;
    }
    Some(remaining - 1)
}

/// The SQ position can still name a posted buffer after reordered completions.
/// Prefer the normal free tail; otherwise use only the newly returned buffer.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    tail >= ENA_RING_DEPTH ==> r.is_none(),
    tail < ENA_RING_DEPTH && !busy ==> r == Some(tail),
    busy && r.is_some() ==> returned == r && r.unwrap() != tail && !still_owned,
    r.is_some() ==> r.unwrap() < ENA_RING_DEPTH,
    tail < ENA_RING_DEPTH && busy && returned.is_some() && !still_owned
        && returned.unwrap() < ENA_RING_DEPTH && returned.unwrap() != tail ==> r == returned,
))]
pub(crate) fn rx_select(
    tail: usize,
    busy: bool,
    returned: Option<usize>,
    still_owned: bool,
) -> Option<usize> {
    if tail >= ENA_RING_DEPTH {
        return None;
    }
    if !busy {
        return Some(tail);
    }
    match returned {
        Some(id) if id < ENA_RING_DEPTH && id != tail && !still_owned => Some(id),
        _ => None,
    }
}

/// Consume the next identity before publication. Until a matching reply,
/// even an ignored error leaves the channel closed to new requests.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    final(next).is_none(),
    r.is_some() <==> (old(next).is_some() && 0 < old(next).unwrap() <= cap),
    r.is_some() ==> r == *old(next),
))]
pub(crate) fn begin_request(next: &mut Option<u16>, cap: u16) -> Option<u16> {
    match next.take() {
        Some(id) if id != 0 && id <= cap => Some(id),
        _ => None,
    }
}

/// Exhaustion disables this channel instead of aliasing an earlier request.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() <==> (0 < issued < cap && reply == issued),
    r.is_some() ==> r.unwrap() == issued + 1 && r.unwrap() <= cap,
))]
pub(crate) fn after_reply(issued: u16, reply: u16, cap: u16) -> Option<u16> {
    if issued != 0 && issued < cap && reply == issued {
        Some(issued + 1)
    } else {
        None
    }
}

/// Policy ceiling, not a measurement of the physical BAR aperture.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LLQ_BAR_WINDOW: u64 = 16_777_216;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LLQ_ENTRY_SIZE: usize = 128;

/// Reject unaligned volatile u64 destinations and any ring extending beyond
/// the low 255 PML4 slots mirrored in the high half. The firmware/device
/// contract must separately supply a mapped BAR covering this prefix.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r.is_some() <==> (bar > 0 && bar % 8 == 0 && off % 8 == 0
        && off as int + 32768 <= 16777216
        && bar as int + off as int + 32768 <= 255 * 549755813888),
    r.is_some() ==> r.unwrap() == bar + off && r.unwrap() % 8 == 0,
))]
pub(crate) fn llq_ring_base(bar: u64, off: u64) -> Option<u64> {
    let bytes = (ENA_RING_DEPTH * LLQ_ENTRY_SIZE) as u64;
    let limit = 255 * 549_755_813_888u64;
    if bar == 0 || bar % 8 != 0 || off % 8 != 0 || off > LLQ_BAR_WINDOW - bytes {
        return None;
    }
    if bar > limit - bytes - off {
        return None;
    }
    Some(bar + off)
}

/// Check a decoded PCI configuration snapshot. This does not establish BAR
/// sizing, config-port serialization or mapping stability after the check.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r <==> (expected_id == observed_id && expected_class == observed_class
        && endpoint && decoding && bar != 0 && bar % 16 == 0
        && bar as int + ENA_DOORBELL_WINDOW as int <= 255 * 549755813888
        && Some(bar) == observed_bar),
))]
pub(crate) fn endpoint_matches(
    expected_id: u32,
    observed_id: u32,
    expected_class: u32,
    observed_class: u32,
    endpoint: bool,
    decoding: bool,
    bar: u64,
    observed_bar: Option<u64>,
) -> bool {
    expected_id == observed_id
        && expected_class == observed_class
        && endpoint
        && decoding
        && bar != 0
        && bar % 16 == 0
        && bar <= 255 * 549_755_813_888u64 - ENA_DOORBELL_WINDOW as u64
        && observed_bar == Some(bar)
}
