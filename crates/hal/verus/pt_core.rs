//! Verus crate root for `crates/hal/src/pt_core.rs` (the production paging
//! walk/map/unmap core and usercopy checks, included by path, never copied)
//! including its inline usercopy `fault` module. Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pt_core.rs"]
pub mod pt_core;

fn main() {}
