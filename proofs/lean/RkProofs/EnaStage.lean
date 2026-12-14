import Std

/- Flatten TX, RX and ring storage in stage_queues iteration order. Input is
   an allocation trace. Returning callbacks receive handles, not proof of
   revocation. None models a truncated trace, not an allocator outcome. -/
namespace EnaStage
variable {E T : Type}

structure Receipt (E T : Type) where
  result : Except E (List T)
  callbacks : List T
  remaining : List (Except E T)

def stage (done : List T) : List T → List (Except E T) → Option (Receipt E T)
  | [], rest => some ⟨.ok done, [], rest⟩
  | _ :: _, [] => none
  | slots@(_ :: _), .error e :: rest =>
      some ⟨.error e, (done ++ slots).take done.length, rest⟩
  | _ :: slots, .ok t :: rest => stage (done ++ [t]) slots rest

theorem rollback (xs done slots : List T) (e : E) (rest : List (Except E T))
    (h : xs.length < slots.length) :
    stage done slots (xs.map Except.ok ++ .error e :: rest) =
      some ⟨.error e, done ++ xs, rest⟩ := by
  induction xs generalizing done slots with
  | nil => cases slots <;> simp_all [stage]
  | cons x xs ih =>
    cases slots with
    | nil => simp at h
    | cons s ss =>
      simp only [List.length_cons, Nat.succ_lt_succ_iff] at h
      simpa [stage] using ih (done ++ [x]) ss h

theorem success (xs done slots : List T) (rest : List (Except E T))
    (h : xs.length = slots.length) :
    stage done slots (xs.map Except.ok ++ rest) = some ⟨.ok (done ++ xs), [], rest⟩ := by
  induction xs generalizing done slots with
  | nil => cases slots <;> simp_all [stage]
  | cons x xs ih =>
    cases slots with
    | nil => simp at h
    | cons s ss =>
      simp only [List.length_cons, Nat.succ.injEq] at h
      simpa [stage] using ih (done ++ [x]) ss h
end EnaStage
