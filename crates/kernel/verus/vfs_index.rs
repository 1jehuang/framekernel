//! Verus crate root for `crates/kernel/src/vfs_index.rs` (the production
//! merged path index HAMT, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]
extern crate alloc;

#[path = "../src/vfs_index_step.rs"]
pub mod vfs_index_step;

#[path = "../src/vfs_index.rs"]
pub mod vfs_index;

fn main() {}
