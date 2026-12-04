//! Verus crate root for `crates/kernel/src/clock_resync.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/clock_resync.rs"]
pub mod clock_resync;

fn main() {}
