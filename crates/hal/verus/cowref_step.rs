//! Verus crate root for `crates/hal/src/cowref_step.rs` (production CoW
//! sharer-count steps, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cowref_step.rs"]
pub mod cowref_step;

fn main() {}
