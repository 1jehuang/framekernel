//! Verus crate root for `crates/kernel/src/wake_ring.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/wake_ring.rs"]
pub mod wake_ring;

fn main() {}
