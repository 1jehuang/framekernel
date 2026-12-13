import RkProofs.StackAck
import RkProofs.WalkEpoch
import RkProofs.DelayedFill

namespace StackAlias.Publish
open FormLang.X86 PagedAlias DelayedFill

def invalidations (xs : List Event) := xs.filterMap fun e => match e with
  | .invalidate cpu => some cpu
  | _ => none

-- A delayed completion on its issuing CPU is inert after the witnessed
-- flush. No quiet suffix required: even later successful fills survive.
theorem ackCancels (xs : List Raw) (cpu cut g : Nat)
    (witness : ∃ j v, j < cut ∧ g ≤ v ∧ xs[j]? = some (.responder cpu v))
    (epoch : Nat → Nat) (s t : MSt) (va : Nat) (wr : Bool) (p : Pending)
    (started : issue s (epoch cpu) va wr = some p) :
    complete t ((invalidations (xs.filterMap project)).foldl WalkEpoch.bump epoch cpu) p = t := by
  have mem : Event.invalidate cpu ∈ xs.filterMap project :=
    List.mem_of_mem_take (fromIndices xs cpu cut g witness)
  have covered : cpu ∈ invalidations (xs.filterMap project) :=
    List.mem_filterMap.mpr ⟨_, mem, rfl⟩
  exact cancelled s t _ _ va wr p started (WalkEpoch.advanced epoch _ cpu covered)

-- A real global write miss on the old table, delayed until after the
-- leaf is removed and the issuing CPU performs a full local invalidation.
private def oldTable : MSt where
  reg _ := 0
  mem a := if a = 256 then 0x1003 else if a = 4096 then 0x183 else 0
  cr3 := 0
  tlb _ _ := none
  btb _ := none
  specCtrl := 0
  cpl := 0

private def removed := flush { oldTable with mem := upd oldTable.mem 4096 0 }

theorem lateGlobal :
    ∃ p, issue oldTable 0 (high + 24) true = some p ∧
      cold removed (high + 24) true = none ∧
      (paged (DelayedFill.insert removed p) (high + 24) true).1 = some 24 ∧
      (paged (complete removed 1 p) (high + 24) true).1 = none := by
  refine ⟨⟨0, GTAG, vpn (high + 24), 66⟩, rfl, ?_⟩
  decide
end StackAlias.Publish
