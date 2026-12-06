//! Batched COM1 control flow. The proof describes requested port actions,
//! not THRE progress, exclusive hardware access, or byte delivery.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// 16550A transmit FIFO depth (enabled by `init_serial`'s FCR write).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TX_FIFO: u32 = 16;

/// One byte: `(must poll THRE first, credit after writing the byte)`.
/// `credit` is the number of FIFO entries proven free by the last poll and
/// not yet used.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires credit <= TX_FIFO,
    ensures
        r.0 == (credit == 0),
        r.1 < TX_FIFO,
        r.1 == (if credit == 0 { TX_FIFO } else { credit }) - 1,
))]
pub fn tx_step(credit: u32) -> (bool, u32) {
    if credit == 0 {
        (true, TX_FIFO - 1)
    } else {
        (false, credit - 1)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Credit after `n` bytes starting from `c`, and the bytes written since the
/// last poll. Starting from 0 credit (no poll yet), the writer never has more
/// than `TX_FIFO` bytes outstanding since its last THRE observation.
pub open spec fn run(c: u32, n: nat) -> u32
    decreases n,
{
    if n == 0 { c } else {
        let prev = run(c, (n - 1) as nat);
        if prev == 0 { (TX_FIFO - 1) as u32 } else { (prev - 1) as u32 }
    }
}

pub proof fn lemma_credit_bounded(n: nat)
    ensures run(0, n) < TX_FIFO || n == 0,
        run(0, n) <= TX_FIFO,
    decreases n,
{
    if n > 0 {
        lemma_credit_bounded((n - 1) as nat);
    }
}

} // verus!

/// Static-dispatch boundary: one request, optionally polling THRE before THR.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait Sink {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn requests(&self) -> Seq<(bool, u8)>; }

    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).requests() == old(self).requests().push((poll, byte)),
    ))]
    fn put(&mut self, poll: bool, byte: u8);
}

#[cfg(verus_keep_ghost)]
verus! {
/// Reference trace: poll at output positions 0, 16, 32, ... independently
/// of both the production credit counter and the input byte position.
pub(crate) open spec fn append(t: Seq<(bool,u8)>, b: u8) -> Seq<(bool,u8)> {
    t.push((t.len() % (TX_FIFO as nat) == 0, b))
}
pub(crate) open spec fn encoded(input: Seq<u8>, n: nat) -> Seq<(bool,u8)>
    decreases n,
{
    if n == 0 { Seq::empty() } else {
        let t = encoded(input, (n-1) as nat);
        let b = input[n-1];
        append(if b == 10 { append(t, 13) } else { t }, b)
    }
}
spec fn credit_at(n: nat) -> int { (16 - n % 16) % 16 }
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires credit < TX_FIFO,
    ensures r < TX_FIFO,
        final(s).requests() == old(s).requests().push((credit == 0, byte)),
        forall|n: nat| credit == #[trigger] credit_at(n) ==> r == credit_at((n+1) as nat),
))]
fn emit<S: Sink>(s: &mut S, credit: u32, byte: u8) -> u32 {
    let (poll, next) = tx_step(credit);
    s.put(poll, byte);
    next
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    final(s).requests() == old(s).requests() + encoded(bytes@, bytes@.len()),
))]
pub(crate) fn send<S: Sink>(s: &mut S, bytes: &[u8]) {
    let mut i = 0usize;
    let mut credit = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(invariant
        i <= bytes.len(), credit < TX_FIFO,
        credit == credit_at(encoded(bytes@, i as nat).len()),
        s.requests() == old(s).requests() + encoded(bytes@, i as nat),
        decreases bytes.len() - i,
    ))]
    while i < bytes.len() {
        let b = bytes[i];
        if b == 10 {
            credit = emit(s, credit, 13);
        }
        credit = emit(s, credit, b);
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(s.requests() =~= old(s).requests() + encoded(bytes@, (i+1) as nat));
        }
        i += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_send_requests() {
        struct Recorder(Vec<(bool, u8)>);
        impl Sink for Recorder {
            fn put(&mut self, poll: bool, byte: u8) {
                self.0.push((poll, byte));
            }
        }
        fn check(input: &[u8]) {
            let mut expected = Vec::new();
            for &byte in input {
                if byte == b'\n' {
                    expected.push(b'\r');
                }
                expected.push(byte);
            }
            let mut sink = Recorder(Vec::new());
            send(&mut sink, input);
            assert!(
                sink.0.into_iter().eq(expected
                    .into_iter()
                    .enumerate()
                    .map(|(i, b)| (i % 16 == 0, b)))
            );
        }
        check(&[]);
        check(&(0..=255).collect::<Vec<u8>>());
        for prefix in 0..=32 {
            let mut input = vec![0xaa; prefix];
            input.extend_from_slice(b"\n\n\r\n\0");
            check(&input);
        }
    }

    #[test]
    fn polls_once_per_fifo_fill() {
        let (mut c, mut polls) = (0, 0);
        for _ in 0..48 {
            let (p, n) = tx_step(c);
            polls += p as u32;
            c = n;
        }
        assert_eq!(polls, 3);
    }
}
