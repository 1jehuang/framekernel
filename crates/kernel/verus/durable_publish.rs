//! Verus crate root for `crates/kernel/src/durable_publish.rs` (crash-state
//! model of durable snapshot publication, included by path; its step order
//! is pinned to `scripts/xboot_store.py` by check-xboot-store-crash.py).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/durable_publish.rs"]
pub mod durable_publish;

fn main() {}
