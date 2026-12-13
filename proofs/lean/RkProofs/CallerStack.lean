import RkProofs.StackMov
import RkProofs.ArrayNative

namespace CallerStack

-- Byte offsets from the caller's RSP. This model addresses aligned word
-- starts, not byte writes, and assumes a writable, private stack frame.
def stores : List (Nat × Nat) := [(1,64),(9,72),(6,80),(11,88),(2,96),(10,104),
  (0,112),(8,120),(6,128),(11,136),(2,144),(10,152)]

def write (r m : Nat → Nat) (op : Nat × Nat) (off : Nat) :=
  if off = op.2 then r op.1 else m off

def source (assignment : Bool) (i : Nat) :=
  match i with
  | 0 => if assignment then 0 else 1
  | 1 => if assignment then 8 else 9
  | 2 => 6
  | 3 => 11
  | 4 => 2
  | _ => 10

def base (assignment : Bool) := if assignment then 112 else 64

theorem layout (r m : Nat → Nat) (assignment : Bool) (i : Nat) (hi : i < 6) :
    stores.foldl (write r) m (base assignment + 8*i) = r (source assignment i) := by
  have cases6 : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
  rcases cases6 with h|h|h|h|h|h <;> subst i <;> cases assignment <;> rfl

theorem bounds (sp : Nat) (aligned : sp % 8 = 0) (room : sp + 160 ≤ 2^64)
    (i : Nat) (hi : i < 6) (assignment : Bool) :
    let a := sp + base assignment + 8*i
    a % 8 = 0 ∧ sp + base assignment ≤ a ∧ a + 8 ≤ sp + base assignment + 48 ∧
    a + 8 ≤ 2^64 ∧ (assignment = true → sp + 112 ≤ a) ∧
    (assignment = false → a + 8 ≤ sp + 112) := by
  cases assignment <;> simp [base] <;> omega

-- The first call may change any other words. The second array needs no
-- assumptions about equality of the two input identities in the caller.
theorem shared (r m after : Nat → Nat)
    (stable : ∀ off, 112 ≤ off → off < 160 → after off = stores.foldl (write r) m off)
    (i : Nat) (lo : 2 ≤ i) (hi : i < 6) :
    after (112 + 8*i) = stores.foldl (write r) m (64 + 8*i) := by
  rw [stable _ (by omega) (by omega)]
  exact (layout r m true i hi).trans ((show r (source true i) = r (source false i) from by
    have h : i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 := by omega
    rcases h with h|h|h|h <;> subst i <;> rfl).trans (layout r m false i hi).symm)

open FormLang FormLang.Sys FormLang.Isa FormLang.Backend.X64 HandbackArgs

/-- From pre-store registers to the wrapper's RAX. `stable` relates just
    the chosen array to its virtual reads. It does not prove translation. -/
theorem verdict (r m word : Nat → Nat) (sp : Nat) (t : XSt) (assignment : Bool)
    (ops : List (Nat × Nat)) (decoded : StackMov.decode StackMov.bytes = some ops)
    (pointer : t.r 7 = sp + base assignment)
    (stable : ∀ off, base assignment ≤ off → off < base assignment + 48 → off % 8 = 0 →
      word (sp + off) = ops.foldl (write r) m off)
    (callSp : t.r RSP + 8 = sp) (aligned : sp % 8 = 0) (room : sp + 160 ≤ W)
    (stack : X86.KBASE + 48 ≤ t.r RSP)
    (args : ∀ i, i < 6 → r (source assignment i) < W)
    (regs : ∀ q, q < 16 → t.r q < W)
    (mw : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8*a - X86.KBASE) < W) :
    ∃ u, LeaseMigration.returnsAtRet (prepare word t loads) u ∧
      (∀ second i, i < 6 →
        let p := sp + base second + 8*i - X86.KBASE
        u.m.mem p = t.m.mem p) ∧
      (u.r 0 = 1 ↔ r (source assignment 1) ≠ 0 ∧
        r (source assignment 0) = r (source assignment 1) ∧ r 6 = r 11 ∧ r 2 = r 10) := by
  have eq : stores = ops := Option.some.inj (StackMov.decoded.symm.trans decoded)
  subst ops
  have read : ∀ i, i < 6 → word (t.r 7 + 8*i) = r (source assignment i) := by
    intro i hi
    rw [pointer, Nat.add_assoc, stable _ (by omega) (by omega) (by cases assignment <;> simp [base] <;> omega)]
    exact layout r m assignment i hi
  have sized : ∀ i, i < 6 → word (t.r 7 + 8*i) < W := by
    intro i hi
    rw [read i hi]
    exact args i hi
  obtain ⟨u,run,_,_,_,_,preserve,_,ok⟩ := ArrayNative.decision word t loads SysVDisp8.decoded
    (some (r 6, r 2)) (by rw [show word (t.r 7 + 16) = r 6 from read 2 (by decide),
      show word (t.r 7 + 32) = r 2 from read 4 (by decide)]) stack sized regs mw
  refine ⟨u,run,?_,?_⟩
  · intro second i hi
    have h := bounds sp aligned room i hi second
    exact preserve (sp + base second + 8*i) (by omega) (by omega) h.1
  rw [ok, show word (t.r 7 + 8) = _ from read 1 (by decide),
    show word (t.r 7) = _ from read 0 (by decide),
    show word (t.r 7 + 24) = r 11 from read 3 (by decide),
    show word (t.r 7 + 40) = r 10 from read 5 (by decide)]
  simp only [Option.some.injEq, Prod.mk.injEq]
end CallerStack
