import FormLang.Sys.Tso

/- Project retired locked claim instructions onto one packed tag word.
`legal` describes the proposal on the sampled word, not on current memory.
`keeps` is the bit-level obligation proved separately by dmaguard_step.
Other writes include peer fetch_and clears and must preserve the tag.
Assumes correct lowering and address selection; no claim about ABA after
free, or successful no-write fast paths reading outside this interval. -/
namespace DmaGuardCas
open FormLang.Isa FormLang.Sys.Tso
abbrev Mem := Nat → Nat

inductive Trace (slot : Nat) (legal : Nat → Nat → Prop) (tagged : Nat → Prop) :
    Mem → List Nat → Mem → Prop where
  | done (m) : Trace slot legal tagged m [] m
  | peer {m n f : Mem} {xs} : (tagged (m slot) → tagged (n slot)) →
      Trace slot legal tagged n xs f → Trace slot legal tagged m xs f
  | cas {m n f r r' : Mem} {xs b b' d a e u} :
      r a = slot → legal (r e) (r u) →
      exec1 (.cmpxchg d a e u) r b m = some (r', b', n) →
      Trace slot legal tagged n xs f → Trace slot legal tagged m (r' d :: xs) f

theorem sticky {slot legal tagged m xs f} (tr : Trace slot legal tagged m xs f)
    (keeps : ∀ x y, legal x y → tagged x → tagged y) (start : tagged (m slot)) :
    tagged (f slot) ∧ ∀ w ∈ xs, tagged w := by
  induction tr with
  | done => simp [start]
  | peer preserve _ ih => exact ih (preserve start)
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
end DmaGuardCas
