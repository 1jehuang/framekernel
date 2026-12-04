//! Verus crate root for `crates/hal/src/dmar_parse.rs` (production DMAR
//! parser, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/dmar_parse.rs"]
pub mod dmar_parse;

fn main() {}
