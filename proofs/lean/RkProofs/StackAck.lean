import RkProofs.StackPublish
namespace StackAlias.Publish
open FormLang.X86 PagedAlias

-- Event projection of tlb_ack::lemma_scan_witnesses. The prefix ends at
-- this CPU's ACK observation, not at a simultaneous snapshot. Responder
-- reads and ACK stores have no table/cache effect and are erased.
def Witness (xs : List Event) (cpu cut : Nat) : Prop :=
  Event.invalidate cpu ∈ xs.take cut

-- The scan need not stop peer activity. From the witnessing invalidation
-- through the query, exclude new publication and local refills. Other
-- invalidations (including nested local responders) preserve coldness.
def quiet (cpu : Nat) : Event → Prop
  | .publish _ _ => False
  | .invalidate _ => True
  | .translate c _ _ => cpu ≠ c

theorem retain (cpu : Nat) (xs : List Event) (h : ∀ e ∈ xs, quiet cpu e) :
    xs.foldl (credit cpu) true = true := by
  induction xs with
  | nil => rfl
  | cons e xs ih =>
    have step : credit cpu true e = true := by
      have q := h e (by simp)
      cases e <;> simp [quiet] at q <;> simp [credit, q]
    rw [List.foldl_cons, step]
    exact ih fun a ha => h a (by simp [ha])

private theorem lastSplit {x : Event} {xs : List Event} (h : x ∈ xs) :
    ∃ a b, xs = a ++ x :: b ∧ x ∉ b := by
  induction xs with
  | nil => contradiction
  | cons y ys ih =>
    by_cases later : x ∈ ys
    · obtain ⟨a,b,eq,no⟩ := ih later
      exact ⟨y :: a, b, by simp [eq], no⟩
    · have same := (List.mem_cons.mp h).resolve_right later
      exact ⟨[], ys, by simp [same], later⟩

-- Require quiescence only after the last target flush. A local refill
-- between the scan read and the query invalidates that guarantee.
theorem scanned (f : Fleet) (xs : List Event) (target : Nat → Prop) (cut : Nat → Nat)
    (observed : ∀ c, target c → Witness xs c (cut c))
    (stable : ∀ c, target c → ∀ before after : List Event,
      xs = before ++ .invalidate c :: after → Event.invalidate c ∉ after →
      ∀ e ∈ after, quiet c e)
    (cpu : Nat) (selected : target cpu) (va : Nat) (wr : Bool) :
    let t := view (xs.foldl run f) cpu
    (paged t va wr).1 = cold t va wr := by
  have mem : Event.invalidate cpu ∈ xs := List.mem_of_mem_take (observed cpu selected)
  obtain ⟨a,b,eq,absent⟩ := lastSplit mem
  apply fresh
  have q := stable cpu selected a b eq absent
  rw [eq, List.foldl_append, List.foldl_cons]
  simp only [credit, ↓reduceIte]
  exact retain cpu b q
-- Keep raw transition indices until after taking each observation prefix.
-- The generation is the value sampled by that responder instance.
inductive Raw where
  | responder (cpu sampled : Nat)
  | edit (slot value : Nat)
  | translation (cpu va : Nat) (wr : Bool)
  | silent

def project : Raw → Option Event
  | .responder c _ => some (.invalidate c)
  | .edit a v => some (.publish a v)
  | .translation c va wr => some (.translate c va wr)
  | .silent => none

theorem fromIndices (xs : List Raw) (cpu cut g : Nat)
    (witness : ∃ j v, j < cut ∧ g ≤ v ∧ xs[j]? = some (.responder cpu v)) :
    Witness (xs.filterMap project) cpu ((xs.take cut).filterMap project).length := by
  obtain ⟨j,v,lt,_,hit⟩ := witness
  have inside : (xs.take cut)[j]? = some (.responder cpu v) := by
    simp [lt, hit]
  have mem := List.mem_of_getElem? inside
  unfold Witness
  have split : xs.filterMap project = (xs.take cut).filterMap project ++ (xs.drop cut).filterMap project := by rw [← List.filterMap_append, List.take_append_drop]
  rw [split]
  rw [List.take_left]
  exact List.mem_filterMap.mpr ⟨_, mem, rfl⟩

-- Raw index zero denotes the publication transition. The witness premise
-- is the shape of the Verus conclusion, not an extraction of its trace.
theorem ackFresh (f : Fleet) (xs : List Raw) (target : Nat → Prop) (cut : Nat → Nat)
    (g : Nat) (witnesses : ∀ c, target c → ∃ j v, 0 < j ∧ j < cut c ∧ g ≤ v ∧
      xs[j]? = some (.responder c v))
    (stable : ∀ c, target c → ∀ before after : List Event,
      xs.filterMap project = before ++ .invalidate c :: after → Event.invalidate c ∉ after →
      ∀ e ∈ after, quiet c e)
    (cpu : Nat) (selected : target cpu) (va : Nat) (wr : Bool) :
    let t := view ((xs.filterMap project).foldl run f) cpu
    (paged t va wr).1 = cold t va wr := by
  refine scanned f _ target (fun c => ((xs.take (cut c)).filterMap project).length)
    ?_ stable cpu selected va wr
  intro c h
  obtain ⟨j,v,_,lt,ge,hit⟩ := witnesses c h
  exact fromIndices xs c (cut c) g ⟨j,v,lt,ge,hit⟩

-- A silent transition before the flush must not be counted as a flush.
example : ([Raw.silent, .responder 3 8].filterMap project).length = 1 ∧
    ([Raw.silent, .responder 3 8].filterMap project).head?.map
      (fun e => match e with | .invalidate c => c | _ => 0) = some 3 := by decide
end StackAlias.Publish
