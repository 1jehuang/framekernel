import Std

/- Sequential RX ownership model. IDs are abstract buffer names, not ring
   positions. The caller supplies an in-range SQ tail and reports absent or
   unavailable completions as none; a malformed packet can still return its ID. An unowned completion is also ignored. -/
namespace EnaRx

structure Event where
  completion : Option Nat
  tail : Nat
  gate : Bool

def pick (remaining : List Nat) (id tail : Nat) : Nat :=
  if tail ∈ remaining then id else tail

-- The second component records the actual post, not merely a candidate.
def step (owned : List Nat) (e : Event) : List Nat × Option Nat :=
  match e.completion with
  | none => (owned, none)
  | some id =>
    if id ∈ owned then
      let remaining := owned.erase id
      let next := pick remaining id e.tail
      if e.gate then (next :: remaining, some next) else (remaining, none)
    else (owned, none)

variable {owned : List Nat} {id tail : Nat} {gate : Bool}

theorem missing : step owned ⟨none, tail, gate⟩ = (owned, none) := rfl

theorem invalid (h : id ∉ owned) :
    step owned ⟨some id, tail, gate⟩ = (owned, none) := by simp [step, h]

theorem fresh (u : owned.Nodup) : pick (owned.erase id) id tail ∉ owned.erase id := by
  unfold pick
  split
  · exact u.not_mem_erase
  · assumption

theorem recycle (u : owned.Nodup) (h : id ∈ owned) :
    let result := step owned ⟨some id, tail, true⟩
    result.2 = some (pick (owned.erase id) id tail) ∧
    result.1.Nodup ∧ result.1.length = owned.length := by
  have pos := List.length_pos_of_mem h
  simp only [step, h, ite_true, List.nodup_cons, List.length_cons, List.length_erase_of_mem h]
  exact ⟨True.intro, ⟨fresh u, u.erase id⟩, by omega⟩

theorem rejected (h : id ∈ owned) :
    step owned ⟨some id, tail, false⟩ = (owned.erase id, none) ∧
    (owned.erase id).length + 1 = owned.length := by
  have pos := List.length_pos_of_mem h
  simp [step, h, List.length_erase_of_mem h]
  omega

-- Quantifying over every finite history also covers every prefix.
theorem history (events : List Event) (u : owned.Nodup) :
    let final := events.foldl (fun s e => (step s e).1) owned
    final.Nodup ∧ final.length ≤ owned.length ∧
      ((∀ e ∈ events, e.gate = true) → final.length = owned.length) := by
  induction events generalizing owned with
  | nil => simp [u]
  | cons e es ih =>
    have one : (step owned e).1.Nodup ∧ (step owned e).1.length ≤ owned.length ∧
        (e.gate = true → (step owned e).1.length = owned.length) := by
      obtain ⟨_ | i, t, g⟩ := e
      · simp [missing, u]
      by_cases h : i ∈ owned
      · cases g
        · obtain ⟨eq, len⟩ := rejected (tail := t) h
          simp [eq, u.erase i]
          omega
        · obtain ⟨_, unique, len⟩ := recycle (tail := t) u h
          simp [unique, len]
      · simp [invalid h, u]
    obtain ⟨unique, bound, same⟩ := ih one.1
    exact ⟨unique, Nat.le_trans bound one.2.1, fun gates =>
      (same (fun a ha => gates a (List.mem_cons_of_mem _ ha))).trans
        (one.2.2 (gates e List.mem_cons_self))⟩

example : step [1, 2] ⟨some 1, 2, true⟩ = ([1, 2], some 1) := by decide
example : step [1, 2] ⟨some 1, 3, true⟩ = ([3, 2], some 3) := by decide

end EnaRx
