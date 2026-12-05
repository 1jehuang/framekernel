//! Verus crate root for `crates/kernel/src/proc_target.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/proc_target.rs"]
pub mod proc_target;

fn main() {}
