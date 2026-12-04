import RkProofs.RustSidedoorGen

/-!
# Rust semantics for the side-door extraction (trusted base, hand-written)

The state-passing semantics of the Rust primitives that the generated
`RustSidedoorOps.lean` (from `crates/kernel/src/sidedoor.rs`) is written in:

* `M := ExceptT Nat (StateM W)`: `Err(-e)` is `throw e`, and effects done before an
  error persist (as in Rust, unlike `StateT _ (Except _)`).
* `W`: the `CountingMapper` meter (`spent`, `fail_alloc`), one `Domain`, one
  `TenantBudget`, the `Kernel` counters.
* **u64/u32 overflow** is `throw PANIC`: the kernel builds with `panic = "abort"`;
  `profile.dev` has overflow checks (abort), `profile.release` does not (wraps).
  Theorems are stated for runs that return `Ok`, so they hold for the checked
  build; for release they hold whenever no overflow happens, and `*_no_overflow`
  lemmas in `RustLink2.lean` give the bounds that exclude it.
* `call`: one `Mapper` call on `CountingMapper`: `fresh_frame` fails with
  `ENOMEM` (12) when `fail_alloc`, every call adds its `charge` to `spent`
  (component overflow panics, as `Cost::add` on u64).
-/

namespace FormLang.RustGen

def U64 : Nat := 2 ^ 64
def U32 : Nat := 2 ^ 32
/-- Overflow abort (not an errno: Rust never returns `Err(0)`). -/
def PANIC : Nat := 0
def ENOMEM : Nat := 12

structure Dom where
  tenant : Nat
  aware_threads : Nat
  unaware_threads : Nat
  pending : Nat
  cross_pending : Bool

structure Budget where
  tenant : Nat
  used : Nat
  max : Nat

/-- `SnapToken` without its frozen generator (reseeding is Kani `fork_reseeds`). -/
structure Tok where
  owner : Nat
  root_gen : Nat

inductive Vis | Public | Private (t : Nat)
  deriving DecidableEq

structure W where
  spent : Cost Res
  fail_alloc : Bool
  dom : Dom
  bud : Budget
  kern : KernelSt

abbrev M := ExceptT Nat (StateM W)

def allRes : List Res := [.ptRead, .ptWrite, .alloc, .flush, .copy, .zero]

def costFits (c : Cost Res) : Bool := allRes.all (fun r => decide (c.get r < U64))

def call (c : MCall) : M Unit := do
  match c with
  | .freshFrame => if (← get).fail_alloc then throw ENOMEM
  | _ => pure ()
  let s ← get
  if !costFits (s.spent + charge c) then throw PANIC
  set { s with spent := s.spent + charge c }

/-- `let mut i = 0; while i < n { f(i); i += 1 }`. -/
def forN : Nat → (Nat → M Unit) → M Unit
  | 0, _ => pure ()
  | k + 1, f => do forN k f; f k

/-- `self.check(cap, owner, right)?`. -/
def checkM (cap : SideCap) (owner right : Nat) : M Unit := do
  if !(check (← get).kern cap owner right) then throw EPERM

/-- Checked `a + b` at width `bound`. -/
def addC (bound a b : Nat) : M Nat := if a + b < bound then pure (a + b) else throw PANIC
/-- Checked `a - b`. -/
def subC (a b : Nat) : M Nat := if b ≤ a then pure (a - b) else throw PANIC

end FormLang.RustGen
