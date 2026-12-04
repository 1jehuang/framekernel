//! Verus crate root for `crates/hal/src/rtc.rs` (production CMOS decode,
//! included by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/rtc.rs"]
pub mod rtc;

fn main() {}
