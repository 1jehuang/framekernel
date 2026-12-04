//! Verus crate root for `crates/hal/src/iommu_plan.rs` (production IOMMU
//! decision/DTE publication plans, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/iommu_plan.rs"]
pub mod iommu_plan;

fn main() {}
