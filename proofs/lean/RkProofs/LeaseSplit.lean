import RkProofs.LeaseCycle

/- One AP, projecting the HELD and PID stores separately. A sole AP control
flow publishes, returns and leaves in program order; SCHED excludes reclaim
while publishing. The slot update is one guarded operation. This does not
model compiler lowering, interrupt reentry or the locking protocol itself. -/
namespace RkProofs.LeaseSplit
open LeaseCycle
inductive Phase where
  | idle | publishing | running | clearing | leaving
  deriving DecidableEq

structure Cpu (α : Type) where
  phase : Phase
  want : Bool
  slot : Option α

variable {α : Type}

def held (p : Phase) := decide (p ≠ .idle)
def pidLive (p : Phase) := decide (p = .running ∨ p = .clearing)

/-- Linearize admission at HELD publication, and handback at deposit or
locked return, not at the later PID clear. -/
def view (c : Cpu α) : State α :=
  ⟨decide (c.phase = .publishing ∨ c.phase = .running), held c.phase, c.want, c.slot⟩

inductive Edge : Cpu α → List (Op α) → Cpu α → Prop where
  | reserve : Edge ⟨.idle,false,none⟩ [.admit] ⟨.publishing,false,none⟩
  | publish : Edge ⟨.publishing,false,none⟩ [] ⟨.running,false,none⟩
  | request {p w x} (b : Bool) : p ≠ .publishing →
      Edge ⟨p,w,x⟩ [.request b] ⟨p,b,x⟩
  | deposit {x} (v : α) : Edge ⟨.running,true,x⟩ [.deposit v]
      ⟨.clearing,true,(LeaseSlot.deposit x v).2⟩
  | locked {x} : Edge ⟨.running,false,x⟩ [.lockedReturn] ⟨.clearing,false,x⟩
  | clear {x w} : Edge ⟨.clearing,w,x⟩ [] ⟨.leaving,w,x⟩
  | leave {x w} : Edge ⟨.leaving,w,x⟩ [.depart] ⟨.idle,w,x⟩
  | consume {x} : Edge ⟨.idle,false,x⟩ [.reclaim] ⟨.idle,false,none⟩

theorem sim {s t : Cpu α} {ops} (e : Edge s ops t) :
    ops.foldl step (view s) = view t := by
  cases e <;> rfl

inductive History : Cpu α → List (Op α) → Prop where
  | boot : History ⟨.idle,false,none⟩ []
  | more {s t ops suffix} : History s ops → Edge s suffix t → History t (ops ++ suffix)

theorem refines {s : Cpu α} {ops} (h : History s ops) : run ops = view s := by
  induction h with
  | boot => rfl
  | more _ e ih =>
    unfold run at *
    rw [List.foldl_append, ih, sim e]

/-- A nonzero PID alone is insufficient: it remains visible after deposit.
Only the running program point can start a new merge. -/
theorem beforeDeposit {s : Cpu α} {ops} (h : History s ops) (atMerge : s.phase = .running)
    (v : α) : LeaseSlot.deposit s.slot v = (true, some v) := by
  have active : (run ops).active = true := by rw [refines h]; simp [view, atMerge]
  have eq := active_slot_empty ops active
  rw [refines h] at eq
  change s.slot = none at eq
  rw [eq, LeaseSlot.deposit_empty]

theorem pendingPid (v : α) : ∃ s : Cpu α, History s [.admit, .request true, .deposit v] ∧
    pidLive s.phase = true ∧ held s.phase = true ∧ s.slot = some v ∧ (view s).active = false := by
  have a := History.more (α := α) .boot .reserve
  have b := History.more a .publish
  have c := History.more b (.request true (by decide))
  exact ⟨_, .more c (.deposit v), rfl, rfl, rfl, rfl⟩
end RkProofs.LeaseSplit
