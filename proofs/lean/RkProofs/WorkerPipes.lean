namespace WorkerPipes

-- Natural-number interpretation of the Verus postcondition, checked by
-- verify-worker-pipes.sh. The history is in serial allocation order.
def limit : Nat := 2^64 - 1

def eligible (floor i o : Nat) (same : Bool) : Prop :=
  same = false ∧ floor > 0 ∧ floor ≤ i ∧ floor ≤ o ∧ i < limit ∧ o < limit

inductive Issued (start : Nat) : Nat → List Nat → Prop where
  | empty : Issued start start []
  | step {n xs} : Issued start n xs → n < limit → Issued start (n+1) (n :: xs)

theorem bounds {s n xs} (h : Issued s n xs) :
    s ≤ n ∧ ∀ x ∈ xs, s ≤ x ∧ x < n := by
  induction h with
  | empty => simp
  | step _ _ ih =>
    constructor
    · omega
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · omega
    · have := ih.2 x hx
      omega

-- For actual issued endpoints, admission is equivalent to both being in
-- the post-freeze history and the pipe objects being distinct.
theorem exact_cut {f n before after i o same}
    (pre : Issued 1 f before) (post : Issued f n after) (cap : n ≤ limit)
    (hi : i ∈ after ++ before) (ho : o ∈ after ++ before) :
    eligible f i o same ↔ same = false ∧ i ∈ after ∧ o ∈ after := by
  have cut (x) (hx : x ∈ after ++ before) :
      (x ∈ after ↔ f ≤ x) ∧ x < limit := by
    rcases List.mem_append.mp hx with a | b
    · have := (bounds post).2 x a
      exact ⟨⟨fun _ => this.1, fun _ => a⟩, by omega⟩
    · have := (bounds pre).2 x b
      have := (bounds post).1
      exact ⟨⟨fun a => ((bounds post).2 x a).1, fun _ => by omega⟩, by omega⟩
  have hf : f > 0 := (bounds pre).1
  simp [eligible, hf, (cut i hi).1, (cut o ho).1, (cut i hi).2, (cut o ho).2]

-- Linearized fetch_update attempts, returning the old counter on success
-- and a zero sentinel on exhaustion. Failed internal CAS retries are silent.
def attempt (n : Nat) : Nat × Nat :=
  if n < limit then (n+1, n) else (n, 0)

theorem attempts (s k : Nat) (hs : 0 < s) (cap : s ≤ limit) :
    ∃ xs, Issued s (min (s+k) limit) xs ∧ xs.Nodup ∧ 0 ∉ xs := by
  induction k with
  | zero => exact ⟨[], by simpa [Nat.min_eq_left cap] using Issued.empty (start := s), by simp⟩
  | succ k ih =>
    obtain ⟨xs, h, hd, hz⟩ := ih
    let n := min (s+k) limit
    by_cases room : n < limit
    · have fresh : n ∉ xs := fun hx => Nat.lt_irrefl n ((bounds h).2 n hx).2
      have pos : n ≠ 0 := by omega
      rw [show min (s+k.succ) limit = n+1 by omega]
      exact ⟨n :: xs, .step h room, List.nodup_cons.mpr ⟨fresh, hd⟩, by simp [Ne.symm pos, hz]⟩
    · rw [show min (s+k.succ) limit = n by omega]
      exact ⟨xs, h, hd, hz⟩

theorem update_cut {s n xs} (h : Issued s n xs) (cap : n ≤ limit) :
    (attempt n).1 = min (n+1) limit ∧
    ((attempt n).2 = 0 ∨ ((attempt n).2 ∉ xs ∧ Issued s (attempt n).1 ((attempt n).2 :: xs))) := by
  unfold attempt
  split
  · rename_i room
    exact ⟨by simp; omega, Or.inr ⟨fun hx => Nat.lt_irrefl n ((bounds h).2 n hx).2, .step h room⟩⟩
  · simp; omega

-- The history cut above is the value read by the floor RMW, not a
-- wall-clock freeze boundary. Model successful RMWs by their returned serial:
-- in the single, non-resetting Issued history, RMW x writes x+1. Assume
-- per-location write/read and read/write coherence for this load. Neither
-- creates any happens-before edge. The Rust memory model, actual lock or
-- scheduler handoffs, FD identity and serial propagation remain premises.
structure Observation (Event : Type) (f : Nat) (issued : List Nat) where
  hb : Event → Event → Prop
  trans : ∀ {a b c}, hb a b → hb b c → hb a c
  issue : Nat → Event
  load : Event
  writeRead : ∀ x ∈ issued, hb (issue x) load → x + 1 ≤ f
  readWrite : ∀ x ∈ issued, hb load (issue x) → f < x + 1

-- A completed pipe publication handed off to the freezing CPU is old.
-- Conversely a creator ordered after snapshot publication is fresh.
-- Require one of these chains per endpoint for the exact equivalence.
inductive Ordered {E f xs} (v : Observation E f xs) (x : Nat) : Prop where
  | old (published : E) : v.hb (v.issue x) published → v.hb published v.load → Ordered v x
  | fresh (published : E) : v.hb v.load published → v.hb published (v.issue x) → Ordered v x

-- One old endpoint suffices even if the other races the load.
theorem reject_published {E f xs i o same x pub} (v : Observation E f xs)
    (hx : x ∈ xs) (endpoint : x = i ∨ x = o)
    (a : v.hb (v.issue x) pub) (b : v.hb pub v.load) : ¬ eligible f i o same := by
  intro accepted
  have := v.writeRead x hx (v.trans a b)
  unfold eligible at accepted
  omega

theorem publication_cut {E f n before after i o same}
    (pre : Issued 1 f before) (post : Issued f n after) (cap : n ≤ limit)
    (v : Observation E f (after ++ before))
    (hi : i ∈ after ++ before) (ho : o ∈ after ++ before)
    (pi : Ordered v i) (po : Ordered v o) :
    eligible f i o same ↔ same = false ∧ v.hb v.load (v.issue i) ∧ v.hb v.load (v.issue o) := by
  have classify (x) (hx : x ∈ after ++ before) (p : Ordered v x) :
      x ∈ after ↔ v.hb v.load (v.issue x) := by
    constructor
    · intro ha
      cases p with
      | old _ a b =>
        have := v.writeRead x hx (v.trans a b)
        have := (bounds post).2 x ha
        omega
      | fresh _ a b => exact v.trans a b
    · intro h
      rcases List.mem_append.mp hx with ha | hb
      · exact ha
      · have := v.readWrite x hx h
        have := (bounds pre).2 x hb
        omega
  rw [exact_cut pre post cap hi ho, classify i hi pi, classify o ho po]

-- Index modifying events by position in PIPE_SERIAL modification order.
-- Successful allocations increment, freeze RMWs add zero. Failed CAS reads
-- are not modifications. Assume each AcqRel RMW synchronizes with the next
-- (which reads its result), and distinct positions for issue and freeze.
-- Neither final FD installation nor wall-clock order is asserted here.
theorem rmw_chain {f xs} (v : Observation Nat f xs)
    {last} (adj : ∀ k, k < last → v.hb k (k+1)) {a b : Nat} (h : a < b) (cap : b ≤ last) : v.hb a b := by
  induction b with
  | zero => omega
  | succ b ih =>
    by_cases eq : a = b
    · subst a; exact adj b cap
    · exact v.trans (ih (by omega) (by omega)) (adj b cap)

theorem rmw_cut {f xs} (v : Observation Nat f xs)
    {last} (adj : ∀ k, k < last → v.hb k (k+1)) (cut : v.load ≤ last)
    (positions : ∀ x ∈ xs, v.issue x ≤ last ∧ v.issue x ≠ v.load)
    {x} (hx : x ∈ xs) : f ≤ x ↔ v.load < v.issue x := by
  constructor
  · intro fresh
    by_cases late : v.load < v.issue x
    · exact late
    have := positions x hx
    have := v.writeRead x hx (rmw_chain v adj (show v.issue x < v.load by omega) cut)
    omega
  · intro later
    have := v.readWrite x hx (rmw_chain v adj later (positions x hx).1)
    omega

-- Negative control: a concurrent load may observe the initial counter even
-- with two successful issuances. Coherence alone cannot imply freshness.
private def unordered : Observation Nat 1 [2, 1] where
  hb := fun _ _ => False
  trans := fun h => h.elim
  issue := id
  load := 0
  writeRead := fun _ _ h => h.elim
  readWrite := fun _ _ h => h.elim

theorem unordered_admission : Issued 1 3 [2, 1] ∧ eligible 1 1 2 false ∧
    ¬ unordered.hb unordered.load (unordered.issue 1) := by
  exact ⟨.step (.step .empty (by decide)) (by decide), by unfold eligible; decide, fun h => h⟩

end WorkerPipes
