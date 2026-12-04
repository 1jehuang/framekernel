//! Pure transmit-credit logic of the batched COM1 writer
//! (`arch::write_serial_batched` in `lib.rs`).
//!
//! Compiled by rustc into `hal` and verified by Verus (root
//! `crates/hal/verus/uart_tx.rs`, every input): the writer polls LSR.THRE
//! exactly when its credit is exhausted, and after a poll writes at most
//! [`TX_FIFO`] bytes before the next one, so it never overruns the 16550A
//! transmit FIFO (THRE set = FIFO empty = 16 free entries).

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

#[cfg(test)]
mod tests {
    use super::*;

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
