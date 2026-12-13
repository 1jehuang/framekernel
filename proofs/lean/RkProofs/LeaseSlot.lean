/-! Each transition represents one serialized critical section. Results are
(return value, next slot). Serialization itself is assumed, not proved. -/
namespace RkProofs.LeaseSlot

variable {Image : Type u}

def deposit (slot : Option Image) (image : Image) : Bool × Option Image :=
  match slot with
  | none => (true, some image)
  | some old => (false, some old)

def take (slot : Option Image) : Option Image × Option Image := (slot, none)

theorem deposit_empty (image : Image) : deposit none image = (true, some image) := rfl

theorem deposit_full (old image : Image) :
    deposit (some old) image = (false, some old) := rfl

/-- Record every return value, in order, up to the next take. -/
def attempts (slot : Option Image) : List Image → List Bool × Option Image
  | [] => ([], slot)
  | image :: rest =>
    let (ok, next) := deposit slot image
    let (results, finalSlot) := attempts next rest
    (ok :: results, finalSlot)

theorem full_rejects_all (old : Image) (later : List Image) :
    attempts (some old) later = (later.map (fun _ => false), some old) := by
  induction later with
  | nil => rfl
  | cons image rest ih => simp only [attempts, deposit_full, ih, List.map_cons]

theorem take_once (slot : Option Image) :
    take slot = (slot, none) ∧ take (take slot).2 = (none, none) := by
  exact ⟨rfl, rfl⟩

theorem first_success_until_take (first : Image) (later : List Image) :
    let (results, slot) := attempts none (first :: later)
    results = true :: later.map (fun _ => false) ∧ slot = some first ∧
      take slot = (some first, none) ∧ take (take slot).2 = (none, none) := by
  simp [attempts, deposit_empty, full_rejects_all, take]

end RkProofs.LeaseSlot
