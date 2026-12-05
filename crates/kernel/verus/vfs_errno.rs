//! Verus crate root for `crates/kernel/src/vfs_errno.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/vfs_errno.rs"]
pub mod vfs_errno;

fn main() {}
