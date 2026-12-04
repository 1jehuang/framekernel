//! Verus crate root for `crates/kernel/src/rng_core.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rng_core.rs"]
pub mod rng_core;

fn main() {}
