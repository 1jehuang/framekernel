//! Verus world of the concurrency shim [`crate::sync`] (sibling of the Loom
//! and Shuttle worlds in `crates/modelcheck`).
//!
//! A Verus crate root path-includes this file as `mod sync`, next to the
//! production modules that name their atomics through `super::sync`
//! (`ipi_bucket`). Here `AtomicU64` is `vstd`'s ghost-carrying atomic: each
//! atomic holds VerusSync tokens under an atomic invariant, and every
//! operation runs through [`atomic_op!`], whose ghost block performs the
//! matching `tokenized_state_machine!` transition. Production (`sync.rs`)
//! and the Loom/Shuttle worlds define the same macro to drop the ghost
//! block and call the real atomic with the stated orderings.
//!
//! Verus models atomics as sequentially consistent, so the orderings named
//! at each call site are not checked here: every call site states the x86
//! ordering it needs for the later x86-TSO proof (form-lang M4), and Loom
//! checks them under C11 at small bounds.
#![allow(unused)]

pub use core::sync::atomic::Ordering;
pub use vstd::atomic_ghost::AtomicU64;

/// One atomic operation with its ghost update (see the module doc). The
/// orderings after `@` are ignored by Verus (sequentially consistent).
macro_rules! atomic_op {
    ($a:expr => $op:ident($($arg:expr),*) @ $($ord:ident),+ ; $($ghost:tt)*) => {
        vstd::atomic_ghost::atomic_with_ghost!($a => $op($($arg),*); $($ghost)*)
    };
}
pub(crate) use atomic_op;

/// Constructors are plain `fn`s in the Verus world (ghost atomics take
/// their tokens at runtime construction).
macro_rules! shim_const_fn {
    ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v fn $($rest)* };
}
pub(crate) use shim_const_fn;
