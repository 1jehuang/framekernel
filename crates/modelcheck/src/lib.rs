//! Host-only model checking of production `hal` concurrency code.
//!
//! Each "world" module defines a `sync` shim (the checker's atomics) and
//! path-includes the production source files, which name their atomics only
//! through `super::sync`. Nothing here is a copy of kernel code.
//!
//! * [`loom_world`]: exhaustive (bounded-preemption) C11 weak-memory checking
//!   with Loom. Used for small state spaces: `SpinLock`, the TLB
//!   publish/ack handshake, the per-CPU root set.
//! * [`shuttle_world`]: randomized/PCT schedule exploration with Shuttle for
//!   larger state spaces: multi-initiator shootdowns with the initiator lock.

pub mod kernel_futex;
pub mod loom_world;
pub mod shuttle_world;

extern crate alloc;
