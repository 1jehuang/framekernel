//! Verus crate root for `crates/kernel/src/image_parse.rs` (the
//! production module, included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/image_parse.rs"]
pub mod image_parse;

fn main() {}
