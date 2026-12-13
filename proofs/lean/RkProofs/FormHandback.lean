import FormLang.Sys.Core
import FormLang.Backend.X64

/-! Present-slot handback check. The caller samples one serialized scheduler
state for the target CPU and supplies faithful, untruncated IDs and epochs.
This is Sys Nat (saturating subtraction), not native wrapping subtraction.
No claim about acquisition, retirement, or epoch allocation. -/
namespace FormLang.Experiments.LeaseHandback
open FormLang.Sys FormLang.Isa

/-- Clear a bit on either direction of mismatch. -/
private def requireEq (bit a b : Exp) : Sys Exp := do
  -- The two scratch registers are private to the enclosing leaf.
  emit (.basic (.sub 17 a.reg b.reg))
  emit (.basic (.sub bit.reg bit.reg 17))
  emit (.basic (.sub 17 b.reg a.reg))
  emit (.basic (.sub bit.reg bit.reg 17))
  return bit

def ownsCompletion (active reply currentPid replyPid currentTid replyTid : Exp) : Sys Exp := do
  let one ← imm 1
  let tmp ← sub one reply
  emit (.basic (.sub one.reg one.reg tmp.reg))
  let nonzero := one
  let epochOk ← requireEq nonzero active reply
  let pidOk ← requireEq epochOk currentPid replyPid
  requireEq pidOk currentTid replyTid

def program := ownsCompletion (arg 0) (arg 1) (arg 2) (arg 3) (arg 4) (arg 5)

def result (s : MSt) : Nat :=
  (srun (gen program) s).regs (program.run ⟨16, .asm []⟩).1.reg

theorem executes (s : MSt) :
    Steps (compile (gen program)) 0 s (compile (gen program)).length
      (srun (gen program) s) (costOf program) := sys_straight program rfl s

open FormLang.Backend.X64

/-- Check wrapper lowering and byte emission, not native semantic equivalence. -/
def native : Except String ByteArray := do
  encodeAll (← fnCode (compile (gen program)) 0)

def emitted : Bool := match native with | .ok b => b.size != 0 | .error _ => false

theorem encodable : emitted = true := by
  decide +kernel

private theorem arithmetic (s : MSt) : result s =
    1 - (1 - s.regs 1) - (s.regs 0 - s.regs 1) - (s.regs 1 - s.regs 0)
      - (s.regs 2 - s.regs 3) - (s.regs 3 - s.regs 2)
      - (s.regs 4 - s.regs 5) - (s.regs 5 - s.regs 4) := by rfl

/-- The two current-ID registers are meaningful only for a present slot. -/
theorem accepts_iff (s : MSt) (slot : Option (Nat × Nat))
    (present : slot = some (s.regs 2, s.regs 4)) :
    result s = 1 ↔ s.regs 1 ≠ 0 ∧ s.regs 0 = s.regs 1 ∧
      slot = some (s.regs 3, s.regs 5) := by
  simp only [arithmetic, present, Option.some.injEq, Prod.mk.injEq]
  omega

/-- Even exact PID/TID reuse is safe provided the old epoch has not recurred. -/
theorem stale_excluded (s : MSt) (distinct : s.regs 0 ≠ s.regs 1) : result s = 0 := by
  rw [arithmetic]
  omega

/-- Negative control: on reuse, substituting the reply epoch for the active
one makes the stale reply pass. Registers are (2, 1, 1, 1, 2, 2). -/
example :
    let s : MSt := { regs := fun i => if i = 0 ∨ i ≥ 4 then 2 else 1, mem := fun _ => 0 }
    result s = 0 ∧ result { s with regs := upd s.regs 0 (s.regs 1) } = 1 := by
  exact ⟨rfl, rfl⟩

end FormLang.Experiments.LeaseHandback
