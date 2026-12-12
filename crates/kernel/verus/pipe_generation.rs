#![feature(proc_macro_hygiene)]
#![allow(dead_code, unused_imports)]

#[path = "../src/linux_abi/tasks/live_snapshot/pipe_generation.rs"]
mod pipe_generation;

#[path = "../src/linux_abi/pipe_serial.rs"]
mod pipe_serial;

fn main() {}
