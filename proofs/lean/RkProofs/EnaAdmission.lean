import FormLang.Sys.Tso

/- Single boot admission word, initially zero. Project the interleaving onto
   retired locked CAS instructions, recording true for entry to setup.
   Setup (including failed attach), Drop, and all other actions must leave
   this word alone. Assumes byte-atomic lowering and the singleton address;
   does not use relaxed CAS to publish any other data or assume progress. -/
namespace EnaAdmission
open FormLang.Isa FormLang.Sys.Tso
abbrev Mem := Nat → Nat

inductive History (gate : Nat) : Mem → List Bool → Mem → Prop where
  | done (m) : History gate m [] m
  | other {m n f : Mem} {xs} : n gate = m gate → History gate n xs f → History gate m xs f
  | attempt {m n f : Mem} {xs} {r : Mem} {b} {r' : Mem} {b' d a e u} :
      r a = gate → r e = 0 → r u = 1 →
      exec1 (.cmpxchg d a e u) r b m = some (r', b', n) →
      History gate n xs f → History gate m (decide (r' d = 0) :: xs) f

def Verdict (gate : Nat) (m : Mem) (xs : List Bool) (f : Mem) : Prop :=
    match xs with
    | [] => f gate = m gate
    | head :: tail => head = decide (m gate = 0) ∧ tail = List.replicate tail.length false ∧ f gate = 1

theorem exact {gate m xs f} (path : History gate m xs f) (bit : m gate = 0 ∨ m gate = 1) :
    Verdict gate m xs f := by
  induction path with
  | done => rfl
  | other eq _ ih => unfold Verdict at ih ⊢; rw [← eq] at bit ⊢; exact ih bit
  | @attempt m n f xs r b r' b' d a e u addr expected new step _ ih =>
    cases b with
    | cons => simp [exec1] at step
    | nil =>
      simp only [exec1, addr, expected, new, Option.some.injEq, Prod.mk.injEq] at step
      have busy : n gate = 1 := by
        rw [← step.2.2]
        rcases bit with h | h <;> simp [h, upd]
      have rest := ih (.inr busy)
      have old : r' d = m gate := by rw [← step.1]; simp [upd]
      unfold Verdict at rest ⊢
      rw [old]
      cases xs with
      | nil => exact ⟨rfl, rfl, rest.trans busy⟩
      | cons x xs =>
        refine ⟨rfl, ?_, rest.2.2⟩
        rw [List.length_cons, List.replicate_succ, rest.1, busy]
        exact congrArg (false :: ·) rest.2.1
end EnaAdmission
