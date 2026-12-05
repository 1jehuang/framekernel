//! Verus crate root for `crates/kernel/src/linux_abi/argcheck.rs` (the
//! production module, included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/linux_abi/argcheck.rs"]
pub mod argcheck;

fn main() {}
