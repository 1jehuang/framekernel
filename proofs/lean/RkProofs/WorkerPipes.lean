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

end WorkerPipes
