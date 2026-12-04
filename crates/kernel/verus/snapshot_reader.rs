//! Verus crate root for `crates/kernel/src/snapshot_reader.rs` (the
//! production module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/snapshot_reader.rs"]
pub mod snapshot_reader;

fn main() {}
