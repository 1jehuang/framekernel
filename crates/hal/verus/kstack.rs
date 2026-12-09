//! Verus crate root for `crates/hal/src/kstack.rs` (production guard-window logic, included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/kstack.rs"]
pub mod kstack;

#[path = "../src/phys.rs"]
mod phys;

fn main() {}
