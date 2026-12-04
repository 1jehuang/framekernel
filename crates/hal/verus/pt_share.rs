//! Verus crate root for `crates/hal/src/pt_share.rs` (production shared
//! page-table link steps, included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pt_share.rs"]
pub mod pt_share;

fn main() {}
