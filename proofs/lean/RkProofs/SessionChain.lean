/- Single-boot model of SESSION. Assume a single atomic modification order,
   initialized at 1, no reset or other writers. A non-retry event tests the
   current word at linearization and publishes and returns its successor on
   success. A lost or spurious CAS publishes and returns nothing; competing
   writes appear as separate events. Order is not caller completion order.
   This assumes Rust/atomic refinement, not progress or tenant isolation. -/
namespace SessionChain

def cap : Nat := 2^48 - 1

inductive Event where
  | retry
  | update

def step (old : Nat) : Event → Nat × Option Nat
  | .retry => (old, none)
  | .update => if old < cap then (old + 1, some (old + 1)) else (old, none)

/-- Chronological trace of the IDs actually returned. -/
def run (old : Nat) : List Event → Nat × List Nat
  | [] => (old, [])
  | e :: es =>
    let (next, id) := step old e
    let (last, ids) := run next es
    (last, id.toList ++ ids)

theorem failed_cas_stutter (old : Nat) (es : List Event) :
    run old (.retry :: es) = run old es := by simp [run, step]

theorem exhausted (es : List Event) : run cap es = (cap, []) := by
  induction es with
  | nil => rfl
  | cons e es ih => cases e <;> simp [run, step, ih]

theorem history (es : List Event) (old : Nat) (h : old ≤ cap) :
    let (last, ids) := run old es
    last = old + ids.length ∧ last ≤ cap ∧
    (old :: ids).Pairwise (· < ·) ∧ (∀ i ∈ ids, i ≤ last) := by
  induction es generalizing old with
  | nil => simp [run, h]
  | cons e es ih =>
    cases e with
    | retry => rw [failed_cas_stutter]; exact ih old h
    | update =>
      by_cases lt : old < cap
      · obtain ⟨count, bound, sorted, upper⟩ := ih (old + 1) lt
        simp only [run, step, lt, ↓reduceIte, Option.toList_some, List.cons_append,
          List.nil_append, List.length_cons]
        refine ⟨by omega, bound, List.pairwise_cons.mpr ⟨?_, sorted⟩, ?_⟩
        · intro i hi
          rcases List.mem_cons.mp hi with rfl | hi
          · omega
          · exact Nat.lt_trans (Nat.lt_succ_self _) ((List.pairwise_cons.mp sorted).1 i hi)
        · intro i hi
          rcases List.mem_cons.mp hi with rfl | hi
          · omega
          · exact upper i hi
      · have eq : old = cap := by omega
        subst old
        simp [exhausted]

theorem from_boot (es : List Event) :
    let (last, ids) := run 1 es
    last = 1 + ids.length ∧ last ≤ 2^48 - 1 ∧
    (1 :: ids).Pairwise (· < ·) ∧ (∀ i ∈ ids, i ≤ last) :=
  history es 1 (by decide)

example : run (cap - 1) [.retry, .update, .update] = (cap, [cap]) := by decide

/-- A tenant already issued in this boot cannot be reissued after any
later interleaving, even if its caller has not returned yet. -/
theorem disjoint_suffix (earlier suffix : List Event) :
    ∀ i ∈ 1 :: (run 1 earlier).2, i ∉ (run (run 1 earlier).1 suffix).2 := by
  obtain ⟨count, bound, _, upper⟩ := from_boot earlier
  obtain ⟨_, _, sorted, _⟩ := history suffix (run 1 earlier).1 bound
  intro i hi later
  have lt := (List.pairwise_cons.mp sorted).1 i later
  rcases List.mem_cons.mp hi with rfl | h
  · omega
  · exact Nat.not_le_of_gt lt (upper i h)

/-- A valid override remains independent of other launchers. A zero or
out-of-range dispatch selects the observed session instead. Model assumes
an in-bounds CPU slot and no intervening write to that particular slot. -/
def selectTenant (raw observed : Nat) : Nat :=
  if 0 < raw ∧ raw ≤ cap then raw else observed

theorem gate_history (es : List Event) (raw : Nat) :
    let observed := (run 1 es).1
    let stored := selectTenant raw 0
    let target := selectTenant stored observed
    1 ≤ target ∧ target ≤ cap ∧
      (0 < raw ∧ raw ≤ cap → target = raw) ∧
      (raw = 0 ∨ raw > cap → target = observed) := by
  obtain ⟨count, bound, _, _⟩ := from_boot es
  change (run 1 es).1 ≤ cap at bound
  simp only [selectTenant]
  split <;> (try split) <;> omega

/-- One non-migrating AP scope, with no other writer to its override.
    Save the raw override, not the resolved identity at scope entry. -/
def saveOverride (raw _entry : Nat) := raw

theorem ap_scope (prior during : List Event) (raw : Nat) :
    let root := (run 1 prior).1
    let later := (run root during).1
    let saved := saveOverride raw root
    selectTenant (selectTenant root 0) later = root ∧
    selectTenant (selectTenant saved 0) later = selectTenant raw later := by
  obtain ⟨count, bound, _, _⟩ := from_boot prior
  change (run 1 prior).1 ≤ cap at bound
  have valid : 0 < (run 1 prior).1 ∧ (run 1 prior).1 ≤ cap := by omega
  by_cases h : 0 < raw ∧ raw ≤ cap <;> simp [saveOverride, selectTenant, valid, h]

/-- Capture the effective BSP gate, then install that identity on the AP.
    The publisher can advance both before adoption and before AP entry. -/
def inheritGate (issued observed : Nat) := selectTenant issued observed

theorem bsp_to_ap (prior beforeAdopt beforeEntry : List Event) :
    let issued := (run 1 prior).1
    let observed := (run issued beforeAdopt).1
    let later := (run observed beforeEntry).1
    let adopted := inheritGate issued observed
    adopted = issued ∧ selectTenant (selectTenant adopted 0) later = issued ∧
      issued ∉ (run observed beforeEntry).2 := by
  obtain ⟨count, bound, _, _⟩ := from_boot prior
  obtain ⟨advance, valid, _, _⟩ := history beforeAdopt _ bound
  obtain ⟨_, _, ordered, _⟩ := history beforeEntry _ valid
  have h : 0 < (run 1 prior).1 ∧ (run 1 prior).1 ≤ cap := by omega
  refine ⟨?_, ?_, ?_⟩
  · simp [inheritGate, selectTenant, h]
  · simp [inheritGate, selectTenant, h]
  intro member
  have lt := (List.pairwise_cons.mp ordered).1 _ member
  omega

/-- Model the pre-claim check for either queue selection or lease reservation.
    The scheduler lock keeps the captured identity stable through bind. -/
def checkedClaim {α : Type} (raw observed : Nat) (claim : α → α) (s : α) :
    Option Nat × α :=
  if 0 < raw ∧ raw ≤ cap then
    (some (selectTenant (selectTenant raw 0) observed), claim s)
  else (none, s)

theorem checked_claim_exact {α : Type} (raw observed : Nat) (claim : α → α) (s : α) :
    checkedClaim raw observed claim s =
      if raw = 0 ∨ raw > cap then (none, s) else (some raw, claim s) := by
  by_cases h : 0 < raw ∧ raw ≤ cap
  · have ok : ¬ (raw = 0 ∨ raw > cap) := by omega
    simp [checkedClaim, selectTenant, h, ok]
  · have bad : raw = 0 ∨ raw > cap := by omega
    simp [checkedClaim, h, bad]

end SessionChain
