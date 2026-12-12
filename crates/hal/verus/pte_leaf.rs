//! Verus crate root for `crates/hal/src/pte_leaf.rs` (FormLang PTE
//! write/clear boundary, G5; included by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pte_leaf.rs"]
pub mod pte_leaf;

fn main() {}
