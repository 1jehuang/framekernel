//! Verus crate root for `crates/kernel/src/vfs_index_merge.rs` (the production
//! index-merge and walk decisions, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/vfs_index_merge.rs"]
pub mod vfs_index_merge;

fn main() {}
