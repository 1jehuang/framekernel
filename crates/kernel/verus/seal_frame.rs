//! Verus crate root for `crates/kernel/src/seal_frame.rs` (the production
//! sealed-image framing, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/seal_frame.rs"]
pub mod seal_frame;

fn main() {}
