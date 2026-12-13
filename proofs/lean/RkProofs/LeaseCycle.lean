import RkProofs.LeaseSpin
import RkProofs.LeaseSlot

/-! One initially idle lease. Assume a total order of atomic steps, including
admission's checks and reservation, and no flag or slot writes outside these
steps. `held` spans admission through departure. A locked return restores the
image directly, bypassing the slot. We assume that path has the required lock.
Requests may change at any time. Disabled operations stutter. This model does
not establish implementation ordering, caller identity, or eventual departure. -/
namespace RkProofs.LeaseCycle

structure State (Image : Type u) where
  active : Bool := false
  held : Bool := false
  want : Bool := false
  slot : Option Image := none

inductive Op (Image : Type u) where
  | request (want : Bool)
  | admit
  | deposit (image : Image)
  | lockedReturn
  | depart
  | reclaim

variable {Image : Type u}

def step (s : State Image) : Op Image → State Image
  | .request want => { s with want }
  | .admit =>
    if !s.active && !s.held && !s.want && s.slot.isNone then
      { s with active := true, held := true }
    else s
  | .deposit image =>
    if s.active then
      { s with active := false, slot := (LeaseSlot.deposit s.slot image).2 }
    else s
  | .lockedReturn => { s with active := false }
  | .depart => if s.active then s else { s with held := false }
  | .reclaim => if s.held then s else { s with slot := (LeaseSlot.take s.slot).2 }

def Valid (s : State Image) : Prop :=
  s.active = true → s.held = true ∧ s.slot = none

theorem step_valid (s : State Image) (op : Op Image) (h : Valid s) :
    Valid (step s op) := by
  cases op <;> simp only [step] <;> try split
  all_goals simp_all [Valid]

theorem history_valid (ops : List (Op Image)) (s : State Image) (h : Valid s) :
    Valid (ops.foldl step s) := by
  induction ops generalizing s with
  | nil => exact h
  | cons op rest ih => exact ih _ (step_valid s op h)

def run (ops : List (Op Image)) : State Image := ops.foldl step {}

theorem active_slot_empty (ops : List (Op Image)) (ha : (run ops).active = true) :
    (run ops).slot = none :=
  (history_valid ops {} (by simp [Valid]) ha).2

/-- For every history prefix, an enabled deposit succeeds and installs its
image without overwriting an earlier one. This is not a guard on deposit. -/
theorem deposit_no_collision (ops : List (Op Image)) (image : Image)
    (ha : (run ops).active = true) :
    LeaseSlot.deposit (run ops).slot image = (true, some image) ∧
    run (ops ++ [.deposit image]) =
      { run ops with active := false, slot := some image } := by
  have ok := active_slot_empty ops ha
  rw [ok, LeaseSlot.deposit_empty]
  change _ ∧ (ops ++ _).foldl step {} = _
  rw [List.foldl_append]
  change _ ∧ step (run ops) (.deposit image) = _
  simp [step, ha, ok, LeaseSlot.deposit_empty]

open FormLang.Sys.Tso.Spin

/-- Bridge a serialized prefix to a guarded inspection of the corresponding
Form occupancy word. The prefix-to-word relation is an explicit hypothesis. -/
theorem guardedDeposit {ps m s f i} (prefixRun : Run (start ps m) s)
    (held : s.pc i = .held) (path : LeaseSpin.Inspect i s f)
    {α : Type} (decode : Nat → Option α) (ops : List (Op α)) (image : α)
    (rep : decode s.value = (run ops).slot) (active : (run ops).active = true) :
    LeaseSlot.deposit (decode (LeaseSpin.load f i)) image = (true, some image) := by
  obtain ⟨_, inv, owns, stable⟩ := LeaseSpin.guarded path (trace_inv (init_inv ps m) prefixRun) held
  unfold LeaseSpin.load
  rw [publication inv owns, stable, rep]
  exact (deposit_no_collision ops image active).1
end RkProofs.LeaseCycle
