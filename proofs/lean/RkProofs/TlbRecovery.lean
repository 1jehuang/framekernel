/-! Assume a lock serializes recovery attempts from begin through commit.
Commit reports the same attempt's local full flush followed by unrestricted
remote completion, never stale results. Failures may linearize at any point.
The lock and hardware reports are assumptions, not proved here. -/
namespace TlbRecovery

inductive State where
  | clean | dirty | recovering

inductive Event where
  | fail | beginRecovery | commit (localFull remoteUnrestrictedOK : Bool)

def step (s : State) : Event → State
  | .fail => .dirty
  | .beginRecovery => if let .dirty := s then .recovering else s
  | .commit true true => if let .recovering := s then .clean else s
  | .commit _ _ => s

def flagged : State → Bool
  | .clean => false
  | _ => true

-- Newest first. Both witnesses stop at the latest failure.
def begun : List Event → Prop
  | [] | .fail :: _ => False
  | .beginRecovery :: _ => True
  | .commit _ _ :: xs => begun xs

def completed : List Event → Prop
  | [] | .fail :: _ => False
  | .commit true true :: xs => begun xs ∨ completed xs
  | _ :: xs => completed xs

private theorem invariant (xs : List Event) :
    match xs.foldr (fun e s => step s e) State.dirty with
    | .dirty => True
    | .recovering => begun xs
    | .clean => completed xs := by
  induction xs with
  | nil => trivial
  | cons e xs ih =>
    rw [List.foldr_cons]
    generalize xs.foldr (fun e s => step s e) State.dirty = s at *
    cases e with
    | commit l r => cases l <;> cases r <;> cases s <;> simp_all [step, completed, begun]
    | _ => cases s <;> simp_all [step, completed, begun]

theorem dirty_persists (s : State) (xs : List Event) (h : ¬ completed xs) :
    flagged (xs.foldr (fun e a => step a e) (step s .fail)) = true := by
  have inv := invariant xs
  change flagged (xs.foldr (fun e a => step a e) State.dirty) = true
  generalize xs.foldr (fun e a => step a e) State.dirty = a at *
  cases a <;> simp_all [flagged]

theorem fresh_recovery_clears (s : State) :
    step (step (step s .fail) .beginRecovery) (.commit true true) = .clean := rfl

end TlbRecovery

namespace TlbRecovery

-- Once a failure has occurred, a successful ACK alone is insufficient:
-- the observation following the round must also be clean. This says
-- nothing about failures after the observation or later frame accesses.
def copyAllowed (ack : Bool) (s : State) := ack && !flagged s

theorem copy_requires_recovery (s : State) (xs : List Event) (ack : Bool)
    (allow : copyAllowed ack (xs.foldr (fun e a => step a e) (step s .fail)) = true) :
    ack = true ∧ completed xs := by
  simp [copyAllowed] at allow
  by_cases done : completed xs
  · simp_all
  · have dirty := dirty_persists s xs done
    simp_all
end TlbRecovery
