//! Verus crate root for `crates/kernel/src/cas_acl.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cas_acl.rs"]
pub mod cas_acl;

fn main() {}
