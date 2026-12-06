//! Verus crate root for `crates/hal/src/kpti_spec.rs` (included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/kpti_plan.rs"]
pub mod kpti_plan;
#[path = "../src/kpti_spec.rs"]
pub mod kpti_spec;

fn main() {}
