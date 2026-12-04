//! Verus crate root for `crates/kernel/src/mount_path.rs` with the
//! production `pathwalk` specs it composes with (both included by path,
//! never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pathwalk.rs"]
pub mod pathwalk;
#[path = "../src/mount_path.rs"]
pub mod mount_path;

fn main() {}
