//! Verus crate root for `crates/hal/src/e1000_ring.rs` (production e1000 ring core, included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/e1000_ring.rs"]
pub mod e1000_ring;

fn main() {}
