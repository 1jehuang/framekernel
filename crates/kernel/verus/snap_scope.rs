//! Verus crate root for `crates/kernel/src/snap_scope.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/snap_scope.rs"]
pub mod snap_scope;

fn main() {}
