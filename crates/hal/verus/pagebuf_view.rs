//! Verus crate root for `crates/hal/src/pagebuf_view.rs` (production PageBuf view logic,
//! included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pagebuf_view.rs"]
pub mod pagebuf_view;

fn main() {}
