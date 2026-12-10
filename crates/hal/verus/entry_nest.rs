//! Verus crate root for `crates/hal/src/entry_nest.rs` (nested interrupt
//! composition over the production `privilege` GS decisions; all included
//! by path). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/entry_nest.rs"]
pub mod entry_nest;
#[path = "../src/privilege.rs"]
pub mod privilege;
#[path = "../src/pt_core.rs"]
pub mod uaccess;

fn main() {}
