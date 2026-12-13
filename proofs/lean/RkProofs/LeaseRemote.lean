import RkProofs.LeaseTso

/- Project the depositing AP's FIFO onto HELD and one SLOT word. Start
with the requested root visible and no older pending HELD write. The last
payload write precedes left(); no further writer to this word until take.
Assume coherent aligned WB accesses and a reader without buffered writes to
these two addresses. Models visibility, not progress or lock ownership. -/
namespace LeaseTso.Remote
open FormLang.Sys.Tso FormLang.Isa

structure Watch where
  held : Nat
  slot : Nat
  root : Nat
  value : Nat
  apart : held ≠ slot

def visible (w : Watch) (m : Mem) := m w.held ≠ w.root → m w.slot = w.value

/-- Every possible flush prefix respects the implication. -/
def safe (w : Watch) (m : Mem) : Buf → Prop
  | [] => visible w m ∧ m w.slot = w.value
  | (a,v)::b => visible w m ∧ safe w (upd m a v) b

theorem deposit (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) : safe w m (b ++ [(w.slot,w.value)]) := by
  induction b generalizing m with
  | nil => simp [safe, visible, live, upd]
  | cons p b ih =>
    rcases p with ⟨a,v⟩
    simp only [List.forall_mem_cons] at pending
    exact ⟨fun h => (h live).elim, ih _ (by simp [upd, Ne.symm pending.1, live]) pending.2⟩

theorem enqueue {w : Watch} {a v : Nat} (other : a ≠ w.slot) (b : Buf) (m : Mem)
    (h : safe w m b) : safe w m (b ++ [(a,v)]) := by
  induction b generalizing m with
  | nil =>
    have e : upd m a v w.slot = w.value := by simp [upd, Ne.symm other, h.2]
    exact ⟨h.1, fun _ => e, e⟩
  | cons p b ih => cases p; exact ⟨h.1, ih _ h.2⟩

inductive Trace (w : Watch) : Buf → Mem → Buf → Mem → Prop where
  | done (b m) : Trace w b m b m
  | flush {b m c n f k r} : TStep ⟨[], r, b⟩ m ⟨[], r, c⟩ n →
      Trace w c n f k → Trace w b m f k
  | store {b m f k a v} : a ≠ w.slot → Trace w (b ++ [(a,v)]) m f k → Trace w b m f k

theorem preserve {w : Watch} {b m f k} (t : Trace w b m f k) (h : safe w m b) :
    safe w k f := by
  induction t with
  | done => exact h
  | flush step _ ih => cases step with | flush => exact ih h.2
  | store other _ ih => exact ih (enqueue other _ _ h)

/-- Even an immediate clear after deposit cannot become visible first. -/
theorem handback (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) {f k}
    (t : Trace w (b ++ [(w.slot,w.value)]) m f k)
    (left : k w.held ≠ w.root) : k w.slot = w.value :=
  by
    have h := preserve t (deposit w m b live pending)
    cases f with
    | nil => exact h.1 left
    | cons p _ => cases p; exact h.1 left

/-- The reader may delay taking SLOT. No re-publication of HELD between
its two loads (SCHED exclusion), and neither location is forwarded locally. -/
theorem delayedTake (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) {f k g n}
    (t : Trace w (b ++ [(w.slot,w.value)]) m f k)
    (left : readB [] k w.held ≠ w.root) (later : Trace w f k g n)
    (noReuse : n w.held = k w.held) : readB [] n w.slot = w.value := by
  have h := preserve later (preserve t (deposit w m b live pending))
  have l : n w.held ≠ w.root := noReuse ▸ (show k w.held ≠ w.root from left)
  cases g with
  | nil => exact h.1 l
  | cons p _ => cases p; exact h.1 l

/-- Nonvacuity: both writes can drain in order, including from a stale slot. -/
theorem drains (w : Watch) (m : Mem) :
    Trace w [(w.slot,w.value)] m [] (upd (upd m w.slot w.value) w.held 0) := by
  apply Trace.store (v := 0) w.apart
  exact .flush (.flush (r := fun _ => 0)) (.flush (.flush (r := fun _ => 0)) (.done _ _))
end LeaseTso.Remote
