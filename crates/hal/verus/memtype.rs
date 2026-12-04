//! Verus crate root for `crates/hal/src/memtype.rs` (production MTRR decode, included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/memtype.rs"]
pub mod memtype;

fn main() {}
