//! Verus crate root for `crates/hal/src/frame_tlb_model.rs` (included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/frame_stack.rs"]
pub mod frame_stack;

#[path = "../src/frame_bitmap.rs"]
pub mod frame_bitmap;

#[path = "../src/frame_bump.rs"]
pub mod frame_bump;

#[path = "../src/frame_scrub.rs"]
pub mod frame_scrub;

#[path = "../src/tlb_retire.rs"]
pub mod tlb_retire;

#[path = "../src/dma_isolation.rs"]
pub mod dma_isolation;

#[path = "../src/dma_pins.rs"]
pub mod dma_pins;

#[path = "../src/frame_tlb_model.rs"]
pub mod frame_tlb_model;

fn main() {}
