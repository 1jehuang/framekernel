//! Verus crate root for `crates/hal/src/nvme_plan.rs` (production NVMe
//! doorbell/slot/PRP geometry, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/nvme_plan.rs"]
pub mod nvme_plan;

fn main() {}
