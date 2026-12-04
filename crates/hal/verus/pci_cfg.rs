//! Verus crate root for `crates/hal/src/pci_cfg.rs` (production PCI
//! CONFIG_ADDRESS encoding, included by path, never copied).
//! Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/pci_cfg.rs"]
pub mod pci_cfg;

fn main() {}
