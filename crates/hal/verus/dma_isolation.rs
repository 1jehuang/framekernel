//! Verus crate root for `crates/hal/src/dma_isolation.rs` (production DMA
//! map/unmap decisions and isolation model, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dma_isolation.rs"]
pub mod dma_isolation;

fn main() {}
