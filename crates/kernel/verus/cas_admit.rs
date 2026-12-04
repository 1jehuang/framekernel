//! Verus crate root for `crates/kernel/src/cas_admit.rs` (the production
//! module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/cas_admit.rs"]
pub mod cas_admit;

fn main() {}
