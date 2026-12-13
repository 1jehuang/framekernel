import Std

/- Chronological, serialized edits to one live lease. Identity and all
non-signal payload are opaque. The returning fault mask is applied last. -/
namespace RkProofs.LeaseSignals

abbrev Mask := BitVec 64

structure State (I P : Type) where
  identity : I
  payload : P
  pending : Mask
  blocked : Mask

inductive Edit where
  | post (mask : Mask)
  | clear (mask : Mask)
  | block (mask : Mask)

variable {I P : Type}

def step (s : State I P) : Edit → State I P
  | .post m => { s with pending := s.pending ||| m }
  | .clear m => { s with pending := s.pending &&& ~~~m }
  | .block m => { s with blocked := m }

def finish (s : State I P) (history : List Edit) (fault : Mask) :=
  let live := history.foldl step s
  { live with pending := live.pending ||| fault }

/-- A pending edit only assigns the bits selected by its mask. -/
def pendingWrite (i : Fin 64) : Edit → Option Bool
  | .post m => if m.getLsbD i then some true else none
  | .clear m => if m.getLsbD i then some false else none
  | .block _ => none

def blockedWrite (i : Fin 64) : Edit → Option Bool
  | .block m => some (m.getLsbD i)
  | _ => none

/-- Scan newest first, falling back to the initial bit if never written. -/
def latest (writes : Edit → Option Bool) (history : List Edit) (initial : Bool) :=
  (history.reverse.findSome? writes).getD initial

theorem history_bits (s : State I P) (history : List Edit) (i : Fin 64) :
    (history.foldl step s).pending.getLsbD i =
      latest (pendingWrite i) history (s.pending.getLsbD i) ∧
    (history.foldl step s).blocked.getLsbD i =
      latest (blockedWrite i) history (s.blocked.getLsbD i) := by
  rw [← List.reverse_reverse history]
  generalize history.reverse = rev
  induction rev with
  | nil => simp [latest]
  | cons e rest ih =>
    simp only [List.reverse_cons, List.foldl_append, List.foldl_cons, List.foldl_nil]
    cases e with
    | post m | clear m | block m =>
      cases h : m[(i : Nat)] <;>
        simp only [step, BitVec.getLsbD_or, BitVec.getLsbD_and, BitVec.getLsbD_not, ih.1, ih.2] <;>
        simp [latest, List.findSome?, pendingWrite, blockedWrite, h]

theorem finish_bits (s : State I P) (history : List Edit) (fault : Mask) (i : Fin 64) :
    (finish s history fault).pending.getLsbD i =
      (latest (pendingWrite i) history (s.pending.getLsbD i) || fault.getLsbD i) ∧
    (finish s history fault).blocked.getLsbD i =
      latest (blockedWrite i) history (s.blocked.getLsbD i) := by
  obtain ⟨hp, hb⟩ := history_bits s history i
  simp only [finish, BitVec.getLsbD_or, hp, hb, and_self]

theorem preserves (s : State I P) (history : List Edit) (fault : Mask) :
    (finish s history fault).identity = s.identity ∧
    (finish s history fault).payload = s.payload := by
  induction history generalizing s with
  | nil => exact ⟨rfl, rfl⟩
  | cons e rest ih =>
    specialize ih (step s e)
    cases e <;> exact ih

/-- The proposal is the result of the mode calculation, before sanitization.
    Delivery is checked at commit, not after a subsequent fault or post. -/
def commitMask (s : State I P) (proposal forced process : Mask) : Option (State I P) :=
  let next := proposal &&& ~~~forced
  if process &&& ~~~next = 0 ∧ s.pending &&& ~~~next = 0 then
    some (step s (.block next))
  else none

theorem commit_safe (s t : State I P) (proposal forced process : Mask)
    (ok : commitMask s proposal forced process = some t) :
    t.pending = s.pending ∧ t.blocked &&& forced = 0 ∧
    (process ||| t.pending) &&& ~~~t.blocked = 0 := by
  simp only [commitMask] at ok
  split at ok
  · rename_i h
    cases ok
    simp only [step, true_and]
    obtain ⟨hp, ht⟩ := h
    generalize s.pending = pending at ht ⊢
    constructor
    · ext i hi
      simp only [BitVec.getElem_and, BitVec.getElem_not]
      cases forced[i] <;> simp
    · rw [BitVec.and_or_distrib_right, hp, ht]
      simp
  · contradiction

/-- For a bit with the same mask value as at commit, with the same process-pending
    snapshot, only a later thread post surviving clears or the final fault
    can make it deliverable. Other bits may be edited arbitrarily. -/
theorem delivery_after_commit (s t : State I P) (proposal forced process fault : Mask)
    (history : List Edit) (i : Fin 64)
    (ok : commitMask s proposal forced process = some t)
    (stable : (finish t history fault).blocked.getLsbD i = t.blocked.getLsbD i) :
    ((process ||| (finish t history fault).pending) &&& ~~~(finish t history fault).blocked).getLsbD i =
      ((latest (pendingWrite i) history false || fault.getLsbD i) && !t.blocked.getLsbD i) := by
  have clean := congrArg (fun x : Mask => x.getLsbD i) (commit_safe s t proposal forced process ok).2.2
  obtain ⟨hp,_⟩ := finish_bits t history fault i
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or, BitVec.getLsbD_not, hp, stable] at clean ⊢
  cases h : history.reverse.findSome? (pendingWrite i) <;>
    simp [latest, h] at clean ⊢ <;> grind

/-- Independent histories may both change pending bits. An untouched bit can
    survive from either initial set only if blocked at commit. Delivery uses
    the latest thread mask, even when it unmasks such a surviving bit. -/
theorem delivery_after_dual_history {J Q : Type} (s t : State I P) (process : State J Q)
    (proposal forced fault : Mask) (processHistory threadHistory : List Edit) (i : Fin 64)
    (ok : commitMask s proposal forced process.pending = some t) :
    (((finish process processHistory 0).pending ||| (finish t threadHistory fault).pending) &&&
      ~~~(finish t threadHistory fault).blocked).getLsbD i =
      ((latest (pendingWrite i) processHistory
          (process.pending.getLsbD i && t.blocked.getLsbD i) ||
        latest (pendingWrite i) threadHistory (t.pending.getLsbD i && t.blocked.getLsbD i) ||
        fault.getLsbD i) && !latest (blockedWrite i) threadHistory (t.blocked.getLsbD i)) := by
  have clean := congrArg (fun x : Mask => x.getLsbD i)
    (commit_safe s t proposal forced process.pending ok).2.2
  have inherited : (process.pending.getLsbD i && t.blocked.getLsbD i) = process.pending.getLsbD i ∧
      (t.pending.getLsbD i && t.blocked.getLsbD i) = t.pending.getLsbD i := by
    simp only [BitVec.getLsbD_and, BitVec.getLsbD_or, BitVec.getLsbD_not] at clean
    cases h : t.blocked.getLsbD i <;> simp [h] at clean ⊢ <;> grind
  obtain ⟨hp, _⟩ := finish_bits process processHistory 0 i
  obtain ⟨ht, hb⟩ := finish_bits t threadHistory fault i
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or, BitVec.getLsbD_not, hp, ht, hb,
    inherited.1, inherited.2, Bool.or_assoc]
  simp

end RkProofs.LeaseSignals
