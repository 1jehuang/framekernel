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

end WorkerPipes
