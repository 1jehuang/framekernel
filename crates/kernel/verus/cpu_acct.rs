//! Verus crate root for `crates/kernel/src/cpu_acct.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cpu_acct.rs"]
pub mod cpu_acct;

fn main() {}
