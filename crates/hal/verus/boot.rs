//! Verus crate root for `crates/hal/src/boot.rs` (production boot handoff cores, included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/boot.rs"]
pub mod boot;

fn main() {}
