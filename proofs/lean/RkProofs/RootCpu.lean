/- Linearized scheduler slots, not PIDs. Charge events assume correct attribution
of running time. This model does not prove dispatch or Rust synchronization. -/
namespace RootCpu

abbrev Counter := Fin (2^64)

def clamp (n : Nat) : Counter :=
  ⟨min n (2^64 - 1), by omega⟩

structure Session where
  baseline : Counter
  elapsed : Counter

abbrev Slot := Option Session
abbrev State := Nat → Slot

def read (s : Slot) : Option Counter :=
  s.map fun a => clamp (a.baseline.val + a.elapsed.val)

inductive Action where
  | adopt (baseline : Counter)
  | charge (delta : Counter)
  | reset

def update (s : Slot) : Action → Slot
  | .adopt b => s.orElse fun _ => some ⟨b, 0⟩
  | .charge d => s.map fun a => { a with elapsed := clamp (a.elapsed.val + d.val) }
  | .reset => none

abbrev Event := Nat × Action

def step (s : State) (e : Event) : State := fun r =>
  if r = e.1 then update (s r) e.2 else s r

def project (r : Nat) (es : List Event) : List Action :=
  es.filterMap fun e => if r = e.1 then some e.2 else none

theorem history_local (s : State) (r : Nat) (es : List Event) :
    es.foldl step s r = (project r es).foldl update (s r) := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih =>
    rw [List.foldl_cons, ih]
    by_cases h : r = e.1 <;> simp [project, step, h]

theorem peer_preservation (s : State) (r : Nat) (es : List Event)
    (peers : ∀ e ∈ es, r ≠ e.1) : es.foldl step s r = s r := by
  induction es generalizing s with
  | nil => rfl
  | cons e es ih =>
    simp only [List.mem_cons, forall_eq_or_imp] at peers
    rw [List.foldl_cons, ih _ peers.2]
    simp [step, peers.1]

theorem inactive_read : read none = none := rfl

/-- Even arbitrary future charges, resets and adoptions cannot distinguish
previous occupants once this slot has been reset. -/
theorem reset_no_carry (s t : State) (r : Nat) (es : List Event) :
    es.foldl step (step s (r, .reset)) r = es.foldl step (step t (r, .reset)) r := by
  simp [history_local, step, update]

theorem reset_adopt_fresh (s : State) (r : Nat) (b : Counter) :
    step (step s (r, .reset)) (r, .adopt b) r = some ⟨b, 0⟩ := by
  simp [step, update]

/-- Sum in unbounded arithmetic. Adoption attempts while active stutter. -/
def charges : List Action → Nat
  | [] => 0
  | .charge d :: xs => d.val + charges xs
  | _ :: xs => charges xs

theorem active_session (xs : List Action) (b e : Counter) (live : .reset ∉ xs) :
    xs.foldl update (some ⟨b, e⟩) = some ⟨b, clamp (e.val + charges xs)⟩ := by
  induction xs generalizing e with
  | nil =>
    have h : clamp e.val = e := Fin.ext (by unfold clamp; simp; omega)
    simp [charges, h]
  | cons a xs ih =>
    cases a with
    | reset => simp at live
    | adopt => exact ih e (by simp_all)
    | charge d =>
      rw [List.foldl_cons]
      change xs.foldl update (some ⟨b, clamp (e.val + d.val)⟩) = _
      rw [ih _ (by simp_all)]
      have h : clamp ((clamp (e.val + d.val)).val + charges xs) =
          clamp (e.val + (d.val + charges xs)) := Fin.ext (by simp [clamp]; omega)
      rw [h, charges]

theorem active_read (s : State) (r : Nat) (es : List Event) (b e : Counter)
    (active : s r = some ⟨b, e⟩) (live : .reset ∉ project r es) :
    read (es.foldl step s r) = some (clamp (b.val + e.val + charges (project r es))) := by
  rw [history_local, active, active_session _ _ _ live]
  apply congrArg some
  apply Fin.ext
  simp [clamp]
  omega

end RootCpu
