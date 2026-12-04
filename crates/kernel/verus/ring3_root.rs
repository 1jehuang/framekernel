//! Verus crate root for `crates/kernel/src/ring3_root.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/ring3_root.rs"]
pub mod ring3_root;

fn main() {}
