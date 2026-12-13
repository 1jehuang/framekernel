import RkProofs.LeaseSpin

/- Project one root's logical leaf onto Y, ignoring hardware A/D updates.
   Assume the private path is guarded by Spin; each installed mapping owns
   one reference. Other roots can change their own references throughout.
   This models lifetime, not byte stability, hardware CAS or allocator layout. -/
namespace CowGuard
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin

structure View where
  hw : State
  peers : Nat

-- The mapping's own reference is separate from other roots' references.
def refs (frame : Nat → Option Nat) (s : View) (p : Nat) :=
  s.peers + if frame s.hw.value = some p then 1 else 0

inductive Window (i : Nat) : View → List View → View → Prop where
  | done (s) : Window i s [] s
  | more {s t u xs} : Inspect i s.hw t.hw → Window i t xs u → Window i s (t :: xs) u

theorem retained {i : Nat} {s f : View} {xs : List View} (frame : Nat → Option Nat) (expected p : Nat)
    (inv : Spin.Inv s.hw) (held : s.hw.pc i = .held)
    (checked : load s.hw i = expected) (mapped : frame expected = some p)
    (path : Window i s xs f) :
    (∀ t ∈ s :: xs, 0 < refs frame t p ∧ load t.hw i = expected ∧
      ∀ j, t.hw.pc j = .held → j = i) ∧ f.hw.value = expected := by
  induction path with
  | done s =>
    have eq := (publication inv held).symm.trans checked
    refine ⟨?_,eq⟩
    intro t ht
    simp only [List.mem_singleton] at ht
    subst t
    exact ⟨by simp [refs,eq,mapped],checked,fun _ h => mutual_exclusion inv h held⟩
  | @more s t u xs step _ ih =>
    have eq := (publication inv held).symm.trans checked
    obtain ⟨_, valid, owner, stable⟩ := guarded step inv held
    have next : load t.hw i = expected := (publication valid owner).trans (stable.trans eq)
    obtain ⟨rest,last⟩ := ih valid owner next
    refine ⟨?_,last⟩
    intro v hv
    rcases List.mem_cons.mp hv with h | h
    · subst v
      exact ⟨by simp [refs,eq,mapped],checked,fun _ h => mutual_exclusion inv h held⟩
    · exact rest v h
end CowGuard

namespace CowGuard
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin

private def lock : TOp := .cmpxchg 4 1 7 3
private def unlock : TOp := .basic (.st 1 7)
def gap := start [([lock, ldY 6, unlock, lock, ldY 5], r0),
  ([lock, stY, unlock], r0)] (fun _ => 0)

private theorem prepend {s t : State} {P : State → Prop} (a : Move s t)
    (h : ∃ u, Run t u ∧ P u) : ∃ u, Run s u ∧ P u := by
  obtain ⟨u, r, p⟩ := h
  exact ⟨u, .step a r, p⟩

-- Two individually protected reads are insufficient. CPU 1 can replace
-- the mapping while CPU 0 allocates outside the guard.
set_option maxRecDepth 4096 in
theorem replaced : ∃ s, Run gap s ∧ s.pc 0 = .held ∧
    reg s.hw 0 6 = 0 ∧ reg s.hw 0 5 = 1 ∧ s.value = 1 := by
  refine prepend (.cpu (i := 0) (by decide) (.cas (by decide) rfl rfl rfl)) ?_
  refine prepend (.cpu (i := 0) (by decide) (.read rfl)) ?_
  refine prepend (.cpu (i := 0) (by decide) (.release (q := .idle) (by decide) rfl rfl)) ?_
  refine prepend (.cpu (i := 0) (by decide) .flush) ?_
  refine prepend (.cpu (i := 1) (by decide) (.cas (by decide) rfl rfl rfl)) ?_
  refine prepend (.cpu (i := 1) (by decide) (.write rfl)) ?_
  refine prepend (.cpu (i := 1) (by decide) (.release (q := .idle) (by decide) rfl rfl)) ?_
  refine prepend (.cpu (i := 1) (by decide) .flush) ?_
  refine prepend (.cpu (i := 1) (by decide) .flush) ?_
  refine prepend (.cpu (i := 0) (by decide) (.cas (by decide) rfl rfl rfl)) ?_
  refine prepend (.cpu (i := 0) (by decide) (.read rfl)) ?_
  exact ⟨_, .refl _, rfl, rfl, rfl, rfl⟩
end CowGuard
