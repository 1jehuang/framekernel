import RkProofs.TableDrain
namespace StackAlias.Publish.Enrollment
open WalkDrain

-- Projection of SC registration events. No offlining, index reuse or
-- wraparound. Each CPU extends the high-water mark before going online.
inductive Op where
  | extend (cpu : Nat)
  | online (cpu : Nat)

structure State where
  bound : Nat
  live : Nat → Bool

def step (s : State) : Op → State
  | .extend i => { s with bound := max s.bound (i+1) }
  | .online i => { s with live := fun j => if j = i then true else s.live j }

def registered (s : State) (i : Nat) := i < s.bound ∧ s.live i = true

theorem sticky (s : State) (i : Nat) (xs : List Op) (h : registered s i) :
    registered (xs.foldl step s) i := by
  induction xs generalizing s with
  | nil => exact h
  | cons e xs ih =>
    apply ih
    obtain ⟨b,on⟩ := h
    cases e with
    | extend c => exact ⟨Nat.lt_of_lt_of_le b (Nat.le_max_left _ _), on⟩
    | online c => exact ⟨b, by simp [step,on]⟩

-- Bound and ONLINE need not be sampled at the same instant or even in
-- the same round. For an unrestricted broadcast these are the only filters.
def selected (s : State) (bounds bits : Nat → List Op) (i : Nat) :=
  i < ((bounds i).foldl step s).bound ∧ ((bits i).foldl step s).live i = true

theorem covered (s : State) (bounds bits : Nat → List Op) (i : Nat)
    (old : registered s i) : selected s bounds bits i :=
  ⟨(sticky s i (bounds i) old).1, (sticky s i (bits i) old).2⟩

theorem reuse (s : State) (bounds bits : Nat → List Op) (me g : Nat)
    (xs : List Raw) (cut : Nat → Nat) (initial : Nat → Local)
    (between : Nat → Nat → List Action) (late : Nat → List Action)
    (prior : ∀ c, ¬ safe (initial c) → registered s c)
    (acks : ∀ c, selected s bounds bits c ∧ c ≠ me →
      ∃ j v, j < cut c ∧ g ≤ v ∧ xs[j]? = some (.responder c v))
    (absent : ∀ c, ∀ a ∈ localTrace c xs (between c) ++ late c, detached a) (c : Nat) :
    let start := if c = me then tick (initial c) .full else initial c
    safe ((localTrace c xs (between c) ++ late c).foldl tick start) := by
  by_cases old : safe (initial c)
  · apply remains _ _ _ (absent c)
    split
    · exact ⟨rfl,rfl⟩
    · exact old
  · exact batchQuiescent me g xs cut (fun i => ¬ safe (initial i))
      (fun i => selected s bounds bits i ∧ i ≠ me)
      (fun i exposed remote => ⟨covered s bounds bits i (prior i exposed),remote⟩)
      acks initial between late (fun i _ => absent i) c old
end StackAlias.Publish.Enrollment
