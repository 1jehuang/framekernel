//! Verus crate root for `crates/hal/src/ivrs_parse.rs` (production IVRS
//! parser, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/ivrs_parse.rs"]
pub mod ivrs_parse;

fn main() {}
