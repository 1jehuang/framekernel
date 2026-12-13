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

namespace StackAlias.Publish.Enrollment
open WalkDrain

-- Projection before unlink. A CPU that has not completed enrollment can
-- take arbitrary steps, but cannot walk a present parent of this tenant.
-- Peers can publish between either pair of the joiner's hooks. The final
-- local flush does not change the SC registration projection.
def admission (s : State) (c : Nat) (w : Local) : Prop :=
  (∃ actions : List Action, (∀ a ∈ actions, detached a) ∧
    w = actions.foldl tick ⟨0,false⟩) ∨
  (∃ (beforeJoin : State) (gap rest : List Op),
    s = rest.foldl step (step (gap.foldl step (step beforeJoin (.extend c))) (.online c)))

theorem priorOfAdmission (s : State) (initial : Nat → Local)
    (history : ∀ i, admission s i (initial i)) (c : Nat) (unsafeWalk : ¬ safe (initial c)) :
    registered s c := by
  rcases history c with ⟨as',absent,h⟩ | ⟨start,gap,rest,h⟩
  · rw [h] at unsafeWalk
    exact False.elim (unsafeWalk (remains _ _ ⟨rfl,rfl⟩ absent))
  · rw [h]
    apply sticky
    refine ⟨?_, by simp [step]⟩
    change c < (gap.foldl step (step start (.extend c))).bound
    suffices mono : ∀ t : State, c < t.bound → c < (gap.foldl step t).bound from
      mono _ (Nat.lt_of_lt_of_le (Nat.lt_succ_self c) (Nat.le_max_right _ _))
    clear h
    induction gap with
    | nil => exact fun _ b => b
    | cons a xs ih =>
      intro t b
      apply ih
      cases a with
      | extend i => exact Nat.lt_of_lt_of_le b (Nat.le_max_left _ _)
      | online i => exact b

theorem reuseFromAdmission (s : State) (bounds bits : Nat → List Op) (me g : Nat)
    (xs : List Raw) (cut : Nat → Nat) (initial : Nat → Local)
    (between : Nat → Nat → List Action) (late : Nat → List Action)
    (history : ∀ c, admission s c (initial c))
    (acks : ∀ c, selected s bounds bits c ∧ c ≠ me →
      ∃ j v, j < cut c ∧ g ≤ v ∧ xs[j]? = some (.responder c v))
    (absent : ∀ c, ∀ a ∈ localTrace c xs (between c) ++ late c, detached a) (c : Nat) :
    let start := if c = me then tick (initial c) .full else initial c
    safe ((localTrace c xs (between c) ++ late c).foldl tick start) := by
  exact reuse s bounds bits me g xs cut initial between late
    (priorOfAdmission s initial history) acks absent c
end StackAlias.Publish.Enrollment
