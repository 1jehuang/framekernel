import RkProofs.CallerStack

namespace StackAlias
open FormLang FormLang.Backend.X64 CallerStack HandbackArgs

-- HAL's high alias is not Form's KBASE. Keep RSP and RDI unchanged;
-- reindex the modeled word memory, not the register values.
def high : Nat := 0xffff800000000000
def scratch : Nat := 0xffffff8000000000
def index (pa : Nat) := high - X86.KBASE + pa

theorem project (pa : Nat) (low : 56 ≤ pa) (top : high + pa + 160 ≤ scratch)
    (va : Nat) (start : high + pa ≤ va + 56) (stop : va < high + pa + 160) :
    high ≤ va ∧ va < scratch ∧ va < W ∧ va - X86.KBASE = index (va - high) ∧
    high + (va - high) = va ∧ (va - high) % 8 = va % 8 := by
  have k : X86.KBASE = 140737488355328 := by decide
  unfold index high scratch at *
  omega

/-- A high-alias caller, assuming its stack interval is backed by the
    corresponding physical words. No premise about the post-call memory.
    The conclusion observes it through the same physical projection. -/
theorem physical (r m : Nat → Nat) (pa : Nat) (t : XSt) (assignment : Bool)
    (ops : List (Nat × Nat)) (decoded : StackMov.decode StackMov.bytes = some ops)
    (low : 56 ≤ pa) (aligned : pa % 8 = 0) (top : high + pa + 160 ≤ scratch)
    (rsp : t.r RSP + 8 = high + pa) (rdi : t.r 7 = high + pa + base assignment)
    (backed : ∀ off, 64 ≤ off → off < 160 → off % 8 = 0 →
      t.m.mem (index (pa + off)) = ops.foldl (write r) m off)
    (args : ∀ i, i < 6 → r (source assignment i) < W)
    (regs : ∀ q, q < 16 → t.r q < W)
    (mw : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8*a - X86.KBASE) < W) :
    ∃ u, LeaseMigration.returnsAtRet (prepare (fun va => t.m.mem (va - X86.KBASE)) t loads) u ∧
      (∀ second i, i < 6 → u.m.mem (index (pa + (base second + 8*i))) =
        ops.foldl (write r) m (base second + 8*i)) ∧
      (u.r 0 = 1 ↔ r (source assignment 1) ≠ 0 ∧
        r (source assignment 0) = r (source assignment 1) ∧ r 6 = r 11 ∧ r 2 = r 10) := by
  have k : X86.KBASE = 140737488355328 := by decide
  have h : high = 18446603336221196288 := rfl
  have s : scratch = 18446743523953737728 := rfl
  have loc (off : Nat) : high + pa + off - X86.KBASE = index (pa + off) := by
    unfold index; omega
  obtain ⟨u,run,kept,ok⟩ := verdict r m (fun va => t.m.mem (va - X86.KBASE))
    (high + pa) t assignment ops decoded rdi (by
      intro off a b align
      rw [loc]
      apply backed _ _ _ align <;> cases assignment <;> simp [base] at * <;> omega)
    rsp (by omega) (by omega) (by omega) args regs mw
  refine ⟨u,run,?_,ok⟩
  intro second i hi
  have same := kept second i hi
  simp only [Nat.add_assoc (high + pa), loc] at same
  rw [same]
  apply backed <;> cases second <;> simp [base] <;> omega
end StackAlias
