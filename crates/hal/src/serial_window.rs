//! Console UART register window for `serial.rs`.
//!
//! Every constructor in `serial.rs` (`parse_spcr_bytes`, `uart_from_pci`,
//! `parse_uart_cmdline`) returns a UART only through
//! `valid_window().then_some(u)`, and `hw` touches MMIO only via `reg_addr`.
//! Verus (root `crates/hal/verus/serial_window.rs`, every field value):
//! `valid_window` is exactly the stated predicate, and on a valid window each
//! `reg_addr(0..8)` access is in-window, naturally aligned, and overflow-free.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A console UART described by firmware (SPCR) or found on PCI.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleUart {
    /// 0 = system memory (MMIO), 1 = system I/O (port).
    pub space: u8,
    pub base: u64,
    /// Distance in bytes between consecutive 16550 registers (1 or 4).
    pub stride: u8,
    /// Access width in bytes (1 or 4).
    pub access: u8,
    /// Baud rate in bits/s, or 0 for "as configured by firmware".
    pub baud: u32,
}

#[cfg(verus_keep_ghost)]
verus! {
/// Spec of `valid_window`.
pub open spec fn window_ok(u: ConsoleUart) -> bool {
    (u.stride == 1 || u.stride == 4)
        && (u.access == 1 || u.access == 4)
        && u.access <= u.stride
        && u.base % (u.access as u64) == 0
        && u.base != 0
        && u.base + 8 * u.stride <= u64::MAX
}
}

impl ConsoleUart {
    /// Address of 16550 register `reg` (0..=7).
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(a =>
        requires
            window_ok(*self),
            reg < 8,
        ensures
            a == self.base + reg * self.stride,
            a >= self.base,
            a + self.access <= self.base + 8 * self.stride,
            a % (self.access as u64) == 0,
    ))]
    pub const fn reg_addr(&self, reg: u8) -> u64 {
        #[cfg(verus_keep_ghost)]
        proof! {
            let r = reg as int;
            let s = self.stride as int;
            let c = self.access as int;
            let b = self.base as int;
            assert(r * s <= 7 * s) by (nonlinear_arith) requires r < 8, s >= 0;
            assert((r * s) % c == 0) by (nonlinear_arith)
                requires s == 1 || s == 4, c == 1 || c == 4, c <= s;
            assert(c > 0);
            assert(b % c == 0);
            vstd::arithmetic::div_mod::lemma_add_mod_noop(b, r * s, c);
            assert(((b % c) + ((r * s) % c)) % c == (b + r * s) % c);
            assert(0int % c == 0);
            assert((b + r * s) % c == 0);
        }
        self.base + reg as u64 * self.stride as u64
    }

    /// The 8-register window is well formed: stride/access in {1, 4}, each
    /// access no wider than the stride (no straddling a neighbour register),
    /// naturally aligned, and `base + 8 * stride` does not overflow.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == window_ok(*self),
    ))]
    pub const fn valid_window(&self) -> bool {
        (self.stride == 1 || self.stride == 4)
            && (self.access == 1 || self.access == 4)
            && self.access <= self.stride
            && self.base % self.access as u64 == 0
            && self.base != 0
            && self.base.checked_add(8 * self.stride as u64).is_some()
    }
}
