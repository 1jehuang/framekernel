//! Verus crate root for `crates/hal/src/dma_pins.rs` (production DMA pin table
//! included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dma_pins.rs"]
pub mod dma_pins;

fn main() {}
