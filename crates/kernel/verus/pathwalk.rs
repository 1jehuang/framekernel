//! Verus crate root for `crates/kernel/src/pathwalk.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pathwalk.rs"]
pub mod pathwalk;

fn main() {}
