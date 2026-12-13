import FormLang.Sys.Core
import RkProofs.HandbackSafe
import RkProofs.FormWrapperResult

/-! Private wait recall on a single scheduler snapshot. Registers 0, 1, 2
hold the shared flag (zero means private), runnable count and leased count.
All arithmetic is Sys Nat with saturating subtraction, not wrapping x86. -/
namespace FormLang.Experiments.LeaseRecall
open FormLang.Sys FormLang.Isa

def shouldRecall (shared runnable leased : Exp) : Sys Exp := do
  let one ← imm 1
  let empty ← sub one leased
  let hasLease ← sub one empty
  let privateLease ← sub hasLease shared
  emit (.basic (.sub one.reg privateLease.reg runnable.reg))
  return one

def program := shouldRecall (arg 0) (arg 1) (arg 2)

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
    1 - (1 - s.regs 2) - s.regs 0 - s.regs 1 := by rfl

theorem verdict (s : MSt) : result s =
    if s.regs 0 = 0 ∧ s.regs 1 = 0 ∧ s.regs 2 ≠ 0 then 1 else 0 := by
  rw [arithmetic]
  split <;> omega

theorem accepts_iff (s : MSt) :
    result s = 1 ↔ s.regs 0 = 0 ∧ s.regs 1 = 0 ∧ s.regs 2 ≠ 0 := by
  rw [arithmetic]
  omega

/-- Negative control: private and idle alone do not justify recall. -/
example :
    let s : MSt := { regs := fun _ => 0, mem := fun _ => 0 }
    result s = 0 ∧ result { s with regs := upd s.regs 2 2 } = 1 := by
  exact ⟨rfl, rfl⟩

/-- The modeled SysV return register returns exactly the recall decision. -/
theorem nativeRecall (s : MSt) (t : XSt)
    (sp : X86.KBASE + 48 ≤ t.r RSP)
    (regs : ∀ r q, homeO r = some q → t.r q = s.regs r)
    (words : ∀ r q, homeO r = some q → s.regs r < W)
    (mem : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8 * a - X86.KBASE) = s.mem a)
    (mw : ∀ a, Win (wEnv 0 t) a → s.mem a < W) :
    ∃ code pc u n, fnCode (compile (gen program)) 0 = .ok code ∧
      XSteps code 0 t pc u n ∧ fetchX code pc = some .ret ∧
      u.r 0 = (if s.regs 0 = 0 ∧ s.regs 1 = 0 ∧ s.regs 2 ≠ 0 then 1 else 0) := by
  obtain ⟨_, run⟩ := LeaseHandback.liftSteps (wEnv 0 t) rfl (executes s)
  cases h : fnCode (compile (gen program)) 0 with
  | error e =>
    have ok := encodable
    simp [emitted, native, h, bind, Except.bind] at ok
  | ok code =>
    obtain ⟨_, u, steps, ret, _, _, _, _, rax, _⟩ := wrapper_result h sp run regs words mem mw
    exact ⟨code, _, u, _, rfl, steps, ret, (show u.r 0 = result s from rax).trans (verdict s)⟩

end FormLang.Experiments.LeaseRecall
