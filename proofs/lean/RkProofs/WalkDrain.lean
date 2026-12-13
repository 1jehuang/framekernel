import FormLang.X86

namespace WalkDrain
open FormLang.X86

/-- Local reachability of one detached child. `pending` counts walks that
can still touch the child, including delayed accessed/dirty writes. `cached`
represents *any* cached route through its former parent. -/
structure Local where
  pending : Nat
  cached : Bool

def safe (s : Local) := s.pending = 0 ∧ s.cached = false

inductive Action where
  | start (parent : Nat)
  | finish
  | full
  | idle

/-- A full invalidation is assumed to cancel or finish all older walks and
clear cached prefixes. Merely dropping the prefix is insufficient. -/
def tick (s : Local) : Action → Local
  | .start e => if present e || s.cached then ⟨s.pending + 1, true⟩ else s
  | .finish => { s with pending := s.pending - 1 }
  | .full => ⟨0, false⟩
  | .idle => s

/-- No new in-memory parent link during the detached interval. Starts via
cached prefixes are *not* excluded, even after the unlink. -/
def detached : Action → Prop
  | .start e => present e = false
  | _ => True

theorem remains (s : Local) (xs : List Action) (h : safe s)
    (absent : ∀ e ∈ xs, detached e) : safe (xs.foldl tick s) := by
  induction xs generalizing s with
  | nil => exact h
  | cons a xs ih =>
    apply ih (tick s a) _ (fun e he => absent e (by simp [he]))
    obtain ⟨p,c⟩ := h
    have d := absent a (by simp)
    cases a <;> simp_all [tick, safe, detached]

theorem drained (s : Local) (xs : List Action) (flush : Action.full ∈ xs)
    (absent : ∀ e ∈ xs, detached e) : safe (xs.foldl tick s) := by
  induction xs generalizing s with
  | nil => contradiction
  | cons a xs ih =>
    have rest : ∀ e ∈ xs, detached e := fun e he => absent e (by simp [he])
    rcases List.mem_cons.mp flush with eq | later
    · subst a; exact remains _ xs ⟨rfl,rfl⟩ rest
    · exact ih _ later rest

-- Without a full flush even an absent parent may admit a new walk.
example : (tick ⟨0,true⟩ (.start 0)).pending = 1 := by decide
end WalkDrain
