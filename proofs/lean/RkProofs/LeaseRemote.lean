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

def drained (w : Watch) (m : Mem) (b : Buf) :=
  m w.slot = w.value ∧ ∀ p ∈ b, p.1 ≠ w.slot

def visible (w : Watch) (m : Mem) (b : Buf) := m w.held ≠ w.root → drained w m b

/-- Every possible flush prefix respects the implication. -/
def safe (w : Watch) (m : Mem) : Buf → Prop
  | [] => visible w m [] ∧ m w.slot = w.value
  | (a,v)::b => visible w m ((a,v)::b) ∧ safe w (upd m a v) b

theorem deposit (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) : safe w m (b ++ [(w.slot,w.value)]) := by
  induction b generalizing m with
  | nil => simp [safe, visible, drained, live, upd]
  | cons p b ih =>
    rcases p with ⟨a,v⟩
    simp only [List.forall_mem_cons] at pending
    exact ⟨fun h => (h live).elim, ih _ (by simp [upd, Ne.symm pending.1, live]) pending.2⟩

private theorem appendOther {w : Watch} {a v : Nat} {b : Buf} {m : Mem}
    (other : a ≠ w.slot) (h : drained w m b) : drained w m (b ++ [(a,v)]) := by
  refine ⟨h.1, ?_⟩
  intro p hp
  rcases List.mem_append.mp hp with old | last
  · exact h.2 p old
  · rw [List.mem_singleton.mp last]; exact other

private theorem extend {w : Watch} {a v : Nat} {b : Buf} {m : Mem}
    (other : a ≠ w.slot) (h : visible w m b) : visible w m (b ++ [(a,v)]) :=
  fun left => appendOther other (h left)

theorem enqueue {w : Watch} {a v : Nat} (other : a ≠ w.slot) (b : Buf) (m : Mem)
    (h : safe w m b) : safe w m (b ++ [(a,v)]) := by
  induction b generalizing m with
  | nil =>
    have e : upd m a v w.slot = w.value := by simp [upd, Ne.symm other, h.2]
    exact ⟨extend other h.1, fun _ => ⟨e, by simp⟩, e⟩
  | cons p b ih => cases p; exact ⟨extend other h.1, ih _ h.2⟩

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

theorem sticky {w : Watch} {b m f k} (t : Trace w b m f k) (h : drained w m b) :
    drained w k f := by
  induction t with
  | done => exact h
  | store other _ ih => exact ih (appendOther other h)
  | flush step _ ih =>
    cases step with
    | flush =>
      simp only [drained, List.forall_mem_cons] at h
      exact ih ⟨by simp [upd, Ne.symm h.2.1, h.1], h.2.2⟩

/-- On observing departure, no older write to SLOT remains in flight. -/
theorem handback (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) {f k}
    (t : Trace w (b ++ [(w.slot,w.value)]) m f k)
    (left : k w.held ≠ w.root) : drained w k f := by
  have h := preserve t (deposit w m b live pending)
  cases f with
  | nil => exact h.1 left
  | cons p _ => cases p; exact h.1 left

/-- After observing departure even HELD reuse cannot hide this value.
Trace still excludes a second SLOT writer before the reader takes it. -/
theorem delayedTake (w : Watch) (m : Mem) (b : Buf) (live : m w.held = w.root)
    (pending : ∀ p ∈ b, p.1 ≠ w.held) {f k g n}
    (t : Trace w (b ++ [(w.slot,w.value)]) m f k)
    (left : readB [] k w.held ≠ w.root) (later : Trace w f k g n) :
    readB [] n w.slot = w.value :=
  (sticky later (handback w m b live pending t left)).1

/-- Nonvacuity: both writes can drain in order, including from a stale slot. -/
theorem drains (w : Watch) (m : Mem) :
    Trace w [(w.slot,w.value)] m [] (upd (upd m w.slot w.value) w.held 0) := by
  apply Trace.store (v := 0) w.apart
  exact .flush (.flush (r := fun _ => 0)) (.flush (.flush (r := fun _ => 0)) (.done _ _))
/-- Concrete delayed read whose endpoints violate the old HELD equality
premise. This is a memory-order witness, not a scheduler reachability claim. -/
theorem reuseWitness (w : Watch) (m : Mem) (live : m w.held = w.root)
    (nz : w.root ≠ 0) :
    let k := upd (upd m w.slot w.value) w.held 0
    let n := upd k w.held w.root
    k w.held ≠ n w.held ∧ readB [] n w.slot = w.value := by
  intro k n
  have again : Trace w [] k [] n :=
    .store w.apart (.flush (.flush (r := fun _ => 0)) (.done _ _))
  constructor
  · simp [k, n, upd, Ne.symm nz]
  · exact delayedTake w m [] live (by simp) (drains w m) (by simp [readB, upd, Ne.symm nz]) again
end LeaseTso.Remote
