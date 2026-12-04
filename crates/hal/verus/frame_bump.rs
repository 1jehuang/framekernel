//! Verus crate root for `crates/hal/src/frame_bump.rs` (included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/frame_stack.rs"]
pub mod frame_stack;
#[path = "../src/frame_bump.rs"]
pub mod frame_bump;

fn main() {}
