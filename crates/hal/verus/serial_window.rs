//! Verus crate root for `crates/hal/src/serial_window.rs` (production console
//! UART register window, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/serial_window.rs"]
pub mod serial_window;

fn main() {}
