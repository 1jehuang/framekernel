//! Verus crate root for `crates/kernel/src/tenant_roots.rs` with the
//! production `mount_path` / `pathwalk` specs it composes with (all included
//! by path, never copied). Run: scripts/verify-verus.sh
#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

extern crate alloc;

#[path = "../src/pathwalk.rs"]
pub mod pathwalk;
#[path = "../src/mount_path.rs"]
pub mod mount_path;
#[path = "../src/tenant_roots.rs"]
pub mod tenant_roots;

fn main() {}
