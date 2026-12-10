//! Verus crate root for `crates/kernel/src/by_path.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]
extern crate alloc;

#[path = "../src/by_path.rs"]
pub mod by_path;

fn main() {}
