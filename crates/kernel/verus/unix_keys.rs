//! Verus crate root for `crates/kernel/src/unix_keys.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/unix_keys.rs"]
pub mod unix_keys;

fn main() {}
