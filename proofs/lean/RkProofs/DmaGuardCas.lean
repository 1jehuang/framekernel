import FormLang.Sys.Tso

/- Project retired locked claim instructions onto one packed tag word.
`legal` describes the proposal on the sampled word, not on current memory.
`keeps` is the bit-level obligation proved separately by dmaguard_step.
Other writes are unchanged words or concrete peer fetch_and clears.
Assumes correct lowering and address selection; no claim about ABA after
free, or successful no-write fast paths reading outside this interval. -/
namespace DmaGuardCas
open FormLang.Isa FormLang.Sys.Tso
abbrev Mem := Nat → Nat

def peerWrite (i w n : Nat) : Prop := n = w ∨ ∃ j < 32, j ≠ i ∧
  n = w &&& ((2^64-1) ^^^ (2^(2*j) ||| 2^(2*j+1)))

inductive Trace (slot : Nat) (legal : Nat → Nat → Prop) (i : Nat) :
    Mem → List Nat → Mem → Prop where
  | done (m) : Trace slot legal i m [] m
  | peer {m n f : Mem} {xs} : peerWrite i (m slot) (n slot) →
      Trace slot legal i n xs f → Trace slot legal i m xs f
  | cas {m n f r r' : Mem} {xs b b' d a e u} :
      r a = slot → legal (r e) (r u) →
      exec1 (.cmpxchg d a e u) r b m = some (r', b', n) →
      Trace slot legal i n xs f → Trace slot legal i m (r' d :: xs) f

theorem sticky {tagged : Nat → Prop} {slot legal i m xs f} (tr : Trace slot legal i m xs f)
    (clears : ∀ x y, peerWrite i x y → tagged x → tagged y)
    (keeps : ∀ x y, legal x y → tagged x → tagged y) (start : tagged (m slot)) :
    tagged (f slot) ∧ ∀ w ∈ xs, tagged w := by
  induction tr with
  | done => simp [start]
  | peer preserve _ ih => exact ih (clears _ _ preserve start)
  | @cas m n f r r' xs b b' d a e u addr proposal step _ ih =>
    cases b with
    | cons => simp [exec1] at step
    | nil =>
      simp only [exec1, addr, Option.some.injEq, Prod.mk.injEq] at step
      have old : r' d = m slot := by rw [← step.1]; simp [upd]
      have next : tagged (n slot) := by
        rw [← step.2.2]
        by_cases h : m slot = r e
        · simpa [h, upd] using keeps _ _ proposal (h ▸ start)
        · simpa [h] using start
      obtain ⟨last, rest⟩ := ih next
      exact ⟨last, by simpa [old, start] using rest⟩

/-- Low bit USER, high bit DMA, indexed by frame within one u64. -/
def dma (i w : Nat) : Prop :=
  w.testBit (2*i) = false ∧ w.testBit (2*i+1) = true

def claim (x y : Nat) : Prop := ∃ j < 32,
  (x.testBit (2*j+1) = false ∧ y = x ||| 2^(2*j)) ∨
  (x.testBit (2*j) = false ∧ y = x ||| 2^(2*j+1))

theorem preserves {i x y} (op : claim x y) (h : dma i x) : dma i y := by
  obtain ⟨j, _, ⟨free, rfl⟩ | ⟨_, rfl⟩⟩ := op
  · have ne : j ≠ i := by rintro rfl; simp [h.2] at free
    have diff : 2*j ≠ 2*i := by omega
    simp [dma, Nat.testBit_or, Nat.testBit_two_pow, h.1, h.2, diff]
  · have ne : 2*j+1 ≠ 2*i := by omega
    simp [dma, Nat.testBit_or, Nat.testBit_two_pow, h.1, h.2, ne]

/-- Concrete u64 fetch_and clear mask for a distinct slot. -/
theorem clearPeer {i j w : Nat} (valid : i < 32) (peer : j ≠ i) (h : dma i w) :
    dma i (w &&& ((2^64-1) ^^^ (2^(2*j) ||| 2^(2*j+1)))) := by
  have hi : 2*i+1 < 64 := by omega
  have lo : 2*j ≠ 2*i+1 := by omega
  have up : 2*j+1 ≠ 2*i+1 := by omega
  simp only [dma, Nat.testBit_and, Nat.testBit_xor, Nat.testBit_or, Nat.testBit_two_pow,
    Nat.testBit_two_pow_sub_one, h.1, h.2]
  simp only [hi, lo, up, decide_true, decide_false]
  simp

theorem protectedWord {slot i m xs f} (tr : Trace slot claim i m xs f)
    (valid : i < 32) (start : dma i (m slot)) : dma i (f slot) ∧ ∀ w ∈ xs, dma i w :=
  by
    refine sticky tr ?_ (fun _ _ => preserves) start
    intro x y op h
    rcases op with rfl | ⟨j, _, peer, rfl⟩
    · exact h
    · exact clearPeer valid peer h

def user (i w : Nat) : Prop :=
  w.testBit (2*i) = true ∧ w.testBit (2*i+1) = false

theorem preservesUser {i x y} (op : claim x y) (h : user i x) : user i y := by
  obtain ⟨j, _, ⟨_, rfl⟩ | ⟨free, rfl⟩⟩ := op
  · have ne : 2*j ≠ 2*i+1 := by omega
    simp [user, Nat.testBit_or, Nat.testBit_two_pow, h.1, h.2, ne]
  · have ne : j ≠ i := by rintro rfl; simp [h.1] at free
    have diff : 2*j ≠ 2*i := by omega
    simp [user, Nat.testBit_or, Nat.testBit_two_pow, h.1, h.2, diff]

theorem clearPeerUser {i j w : Nat} (valid : i < 32) (peer : j ≠ i) (h : user i w) :
    user i (w &&& ((2^64-1) ^^^ (2^(2*j) ||| 2^(2*j+1)))) := by
  have validBit : 2*i < 64 := by omega
  have lo : 2*j ≠ 2*i := by omega
  have up : 2*j+1 ≠ 2*i := by omega
  simp only [user, Nat.testBit_and, Nat.testBit_xor, Nat.testBit_or, Nat.testBit_two_pow,
    Nat.testBit_two_pow_sub_one, h.1, h.2]
  simp only [validBit, lo, up, decide_true, decide_false]
  simp

theorem userProtectedWord {slot i m xs f} (tr : Trace slot claim i m xs f)
    (valid : i < 32) (start : user i (m slot)) : user i (f slot) ∧ ∀ w ∈ xs, user i w := by
  refine sticky tr ?_ (fun _ _ => preservesUser) start
  intro x y op h
  rcases op with rfl | ⟨j, _, peer, rfl⟩
  · exact h
  · exact clearPeerUser valid peer h
end DmaGuardCas
