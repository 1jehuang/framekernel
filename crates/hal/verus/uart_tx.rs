//! Verus crate root for `crates/hal/src/uart_tx.rs` (production batched COM1 request trace, included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/uart_tx.rs"]
pub mod uart_tx;

fn main() {}
