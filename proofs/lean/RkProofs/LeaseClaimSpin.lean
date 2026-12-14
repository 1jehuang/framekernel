import RkProofs.LeaseSpin
import RkProofs.LeaseRemove

/- One owner lifetime. As in LeaseRecordSpin, assume the vector projects to
   Form word Y, edits linearize under Spin and tags identify CPU/thread pairs.
   The claim phase is ghost state, not a second atomic hardware write. Capture
   transfers a running claim to the reclaimer without deleting its record. -/
namespace LeaseClaimSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin LeaseRemove

inductive Edit : Claims → List Nat → Claims → List Nat → Prop where
  | lend {c xs i} : c i = Phase.free → Edit c xs (change c i .running) (xs ++ [i])
  | restore {c pre post i} : c i ≠ Phase.free →
      Edit c (pre ++ i :: post) (change c i .free) (swapRemove pre post)

inductive Trace (decode : Nat → List Nat) : State → State → Claims → Prop where
  | start (s) : Trace decode s s (fun _ => .free)
  | unchanged {s t u c} : Trace decode s t c → Move t u → u.value = t.value → Trace decode s u c
  | capture {s t c i tag} : Trace decode s t c → t.pc i = .held → c tag = .running →
      Trace decode s t (change c tag .captured)
  | commit {s t f : State} {i th m v c d} : Trace decode s t c → t.pc i = .held →
      Inspect i t f → (hi : i < f.hw.ths.length) →
      Act f.hw.ths[i] f.hw.mem (f.pc i) f.value th m .held v →
      Edit c (decode (load t i)) d (decode v) → Trace decode s (advance f i th m .held v) d

theorem serial {decode s t c} (trace : Trace decode s t c) (init : Inv s)
    (empty : decode s.value = []) : Inv t ∧ Reach c (decode t.value) := by
  induction trace with
  | start => exact ⟨init, empty.symm ▸ Reach.empty⟩
  | unchanged _ move eq ih => exact ⟨step_inv ih.1 move, eq.symm ▸ ih.2⟩
  | capture _ _ live ih => exact ⟨ih.1, .capture ih.2 live⟩
  | @commit t f i th m v c d _ held path hi act edit ih =>
    obtain ⟨_, valid, _, _⟩ := guarded path ih.1 held
    refine ⟨step_inv valid (.cpu hi act), ?_⟩
    unfold load at edit
    rw [publication ih.1 held] at edit
    have current := ih.2
    change Reach d (decode v)
    generalize decode t.value = xs at current edit
    generalize decode v = ys at edit ⊢
    cases edit with
    | lend free => exact .lend current free
    | restore live => exact .restore current live

-- No premise that lookup succeeded, including after arbitrary peer steps.
theorem visible {decode s t f c i tag} (trace : Trace decode s t c) (init : Inv s)
    (empty : decode s.value = []) (held : t.pc i = .held) (path : Inspect i t f)
    (live : c tag ≠ Phase.free) :
    (decode (load f i)).count tag = 1 ∧ ∃ pre post, decode (load f i) = pre ++ tag :: post ∧
      Reach (change c tag .free) (swapRemove pre post) := by
  obtain ⟨valid, history⟩ := serial trace init empty
  obtain ⟨_, final, owner, stable⟩ := guarded path valid held
  unfold load
  rw [publication final owner, stable]
  exact restorable history live

-- This establishes a serial drain from the observed snapshot, not that a
-- reclaimer will run or keep the lock until the batch has been applied.
theorem visible_batch {decode s t f c i} (trace : Trace decode s t c) (init : Inv s)
    (empty : decode s.value = []) (held : t.pc i = .held) (path : Inspect i t f)
    (batch : List Nat) :
    (∃ d ys, Drain c (decode (load f i)) batch d ys) ↔
      batch.Nodup ∧ ∀ tag ∈ batch, c tag = .captured := by
  obtain ⟨valid, history⟩ := serial trace init empty
  obtain ⟨_, final, owner, stable⟩ := guarded path valid held
  unfold load
  rw [publication final owner, stable]
  exact drain_iff history batch

end LeaseClaimSpin
