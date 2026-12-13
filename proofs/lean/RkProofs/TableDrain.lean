import RkProofs.StackAck
import RkProofs.WalkDrain

namespace StackAlias.Publish
open WalkDrain

-- Each CPU has its own local observations between raw transitions. The
-- indexed responder itself is never erased, even if ACK writes are silent.
def localTrace (cpu : Nat) (xs : List Raw) (between : Nat → List Action) : List Action :=
  xs.zipIdx.flatMap fun e => between e.2 ++ match e.1 with
    | .responder c _ => if cpu = c then [.full] else []
    | _ => []

theorem remoteDrain (cpu cut g : Nat) (xs : List Raw) (between : Nat → List Action)
    (h : ∃ j v, j < cut ∧ g ≤ v ∧ xs[j]? = some (.responder cpu v))
    (s : Local) (absent : ∀ a ∈ localTrace cpu xs between, detached a) :
    safe ((localTrace cpu xs between).foldl tick s) := by
  obtain ⟨j,v,lt,_,hit⟩ := h
  have atIndex : xs.zipIdx[j]? = some (.responder cpu v, j) := by
    simp [List.getElem?_zipIdx, hit]
  apply drained _ _ _ absent
  exact List.mem_flatMap.mpr ⟨_, List.mem_of_getElem? atIndex, by simp⟩

-- All possibly exposed CPUs must be included. Local invalidation is prior
-- to the remote scan. Late walk actions after the scan are allowed too.
theorem batchQuiescent (me g : Nat) (xs : List Raw) (cut : Nat → Nat)
    (exposed target : Nat → Prop) (coverage : ∀ c, exposed c → c ≠ me → target c)
    (acks : ∀ c, target c → ∃ j v, j < cut c ∧ g ≤ v ∧ xs[j]? = some (.responder c v))
    (initial : Nat → Local) (between : Nat → Nat → List Action) (late : Nat → List Action)
    (absent : ∀ c, exposed c → ∀ a ∈ localTrace c xs (between c) ++ late c, detached a)
    (c : Nat) (seen : exposed c) :
    let start := if c = me then tick (initial c) .full else initial c
    safe ((localTrace c xs (between c) ++ late c).foldl tick start) := by
  by_cases self : c = me
  · simp only [self, ↓reduceIte]
    subst c
    exact remains _ _ ⟨rfl,rfl⟩ (absent me seen)
  · simp only [ite_eq_right self, List.foldl_append]
    apply remains
    · exact remoteDrain c (cut c) g xs (between c) (acks c (coverage c seen self)) (initial c)
        (fun a ha => absent c seen a (List.mem_append_left _ ha))
    · exact fun a ha => absent c seen a (List.mem_append_right _ ha)
-- A peer-only ACK does not protect this CPU, and a start after a full
-- flush can still reach the child if a parent mapping reappears.
private def exercise (c parent : Nat) : Nat :=
  let actions := localTrace 1 [.responder c 7] (fun _ => [.start 0])
  ((actions ++ [Action.start parent]).foldl tick ⟨1,true⟩).pending

theorem exposureCases : exercise 1 0 = 0 ∧ exercise 2 0 = 3 ∧ exercise 1 1 = 1 := by
  decide
end StackAlias.Publish
