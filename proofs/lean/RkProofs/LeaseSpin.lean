import FormLang.Sys.TsoSpin
import RkProofs.LeaseSlot

/- Project one SLOT lock and its guarded occupancy word onto Form TSO.
Between inspection and insertion the holder neither unlocks nor writes Y.
Other CPUs are unrestricted Spin actors. Assumes the HAL CAS/store lowering,
well-bracketed guard use, and faithful occupancy encoding (not Rust layout).
No progress claim or proof of interrupt/unsafe-code refinement. -/
namespace LeaseSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin RkProofs.LeaseSlot

def load (s : State) (i : Nat) := readB (buf s.hw i) s.hw.mem Y

private theorem writer {t m q v u n z w} (a : Act t m q v u n z w)
    (changed : w ≠ v) : q = .held := by
  cases a <;> simp_all

/-- Read-only holder steps include its own flushes. In particular we do
not require the competing CPUs to be read-only. -/
inductive Inspect (i : Nat) : State → State → Prop where
  | done (s) : Inspect i s s
  | next {s f : State} {j t m q v} (hj : j < s.hw.ths.length)
      (act : Act s.hw.ths[j] s.hw.mem (s.pc j) s.value t m q v)
      (localStep : j = i → q = .held ∧ v = s.value)
      (rest : Inspect i (advance s j t m q v) f) : Inspect i s f

theorem guarded {i s f} (path : Inspect i s f) (inv : Inv s) (held : s.pc i = .held) :
    Run s f ∧ Inv f ∧ f.pc i = .held ∧ f.value = s.value := by
  induction path with
  | done => exact ⟨.refl _, inv, held, rfl⟩
  | @next s f j t m q v hj act localStep _ ih =>
    have move := Move.cpu hj act
    have same : v = s.value := by
      apply Classical.byContradiction
      intro h
      have eq := mutual_exclusion inv (writer act h) held
      exact h (localStep eq).2
    have keeps : (advance s j t m q v).pc i = .held := by
      by_cases eq : j = i
      · simp [advance, eq, (localStep eq).1]
      · simp [advance, eq, held]
    obtain ⟨run, valid, owner, stable⟩ := ih (step_inv inv move) keeps
    exact ⟨.step move run, valid, owner, stable.trans same⟩

/-- Both insert and take decisions agree with the latest issued word, even
if its release was buffered before the current acquisition. -/
theorem agreement {ps m s f i} (prefixRun : Run (start ps m) s)
    (held : s.pc i = .held) (path : Inspect i s f)
    {α : Type} (decode : Nat → Option α) (incoming : α) :
    deposit (decode (load s i)) incoming = deposit (decode f.value) incoming ∧
    take (decode (load s i)) = take (decode f.value) := by
  have inv := trace_inv (init_inv ps m) prefixRun
  have stable := (guarded path inv held).2.2.2
  unfold load
  rw [publication inv held, stable]
  exact ⟨rfl, rfl⟩

/-- An occupied word observed at acquisition cannot become empty before
refusal, even if other CPUs keep trying to take the lock. -/
theorem refusal {ps m s f i} (prefixRun : Run (start ps m) s)
    (held : s.pc i = .held) (path : Inspect i s f)
    {α : Type} (decode : Nat → Option α) (old incoming : α)
    (occupied : decode s.value = some old) :
    load s i = load f i ∧ (∀ j, f.pc j = .held → j = i) ∧
    deposit (decode (load f i)) incoming = (false, some old) := by
  have inv := trace_inv (init_inv ps m) prefixRun
  obtain ⟨_, valid, owner, stable⟩ := guarded path inv held
  refine ⟨?_, fun j h => mutual_exclusion valid h owner, ?_⟩
  · exact (publication inv held).trans (stable.symm.trans (publication valid owner).symm)
  · unfold load
    rw [publication valid owner, stable, occupied, deposit_full]
end LeaseSpin
