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

namespace LeaseClaimSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin LeaseRemove

/-- A holder checks a captured tag against its own load and issues a
    swap removal. Peer steps and buffered flushes can occur before each
    commit. The encoding of each edit is a refinement assumption. -/
inductive Batch (decode : Nat → List Nat) (i : Nat) :
    State → Claims → List Nat → State → Claims → Prop where
  | done (s c) : Batch decode i s c [] s c
  | next {s f u : State} {c d tag pre post tags th m v} :
      Inspect i s f → (hi : i < f.hw.ths.length) →
      Act f.hw.ths[i] f.hw.mem (f.pc i) f.value th m .held v →
      c tag = .captured → decode (load f i) = pre ++ tag :: post →
      decode v = swapRemove pre post →
      Batch decode i (advance f i th m .held v) (change c tag .free) tags u d →
      Batch decode i s c (tag :: tags) u d

theorem batch_serial {decode i s c tags u d} (b : Batch decode i s c tags u d)
    (valid : Inv s) (held : s.pc i = .held) :
    Inv u ∧ u.pc i = .held ∧ Drain c (decode s.value) tags d (decode u.value) := by
  induction b with
  | done => exact ⟨valid, held, .done⟩
  | @next s f u c d tag pre post tags th m v path hi act cap read write _ ih =>
    obtain ⟨_, inv, owner, stable⟩ := guarded path valid held
    unfold load at read
    rw [publication inv owner, stable] at read
    obtain ⟨final, lock, drain⟩ := ih (step_inv inv (.cpu hi act)) (by simp [advance])
    change Drain _ (decode v) _ _ _ at drain
    rw [write] at drain
    rw [read]
    exact ⟨final, lock, .next cap drain⟩

theorem batch_effect {decode i s t c tags u d} (trace : Trace decode s t c)
    (init : Inv s) (empty : decode s.value = []) (held : t.pc i = .held)
    (b : Batch decode i t c tags u d) :
    Reach d (decode (load u i)) ∧ tags.Nodup ∧ (∀ tag ∈ tags, c tag = .captured) ∧
      ∀ j, d j = if j ∈ tags then .free else c j := by
  obtain ⟨valid, history⟩ := serial trace init empty
  obtain ⟨final, owner, drain⟩ := batch_serial b valid held
  unfold load
  rw [publication final owner]
  exact drain_effect history drain

end LeaseClaimSpin

namespace LeaseClaimSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin LeaseRemove

/-- Compare two actual guarded loads, not the unflushed memory word. -/
theorem batch_coverage {decode i s t c tags u d} (trace : Trace decode s t c)
    (init : Inv s) (empty : decode s.value = []) (held : t.pc i = .held)
    (b : Batch decode i t c tags u d) :
    (decode (load t i)).Perm (tags ++ decode (load u i)) ∧
    (decode (load u i) = [] ↔ ∀ j, c j ≠ .free → j ∈ tags) := by
  obtain ⟨valid, history⟩ := serial trace init empty
  obtain ⟨final, owner, drain⟩ := batch_serial b valid held
  unfold load
  rw [publication valid held, publication final owner]
  exact ⟨drain_partition drain, drain_empty_iff history drain⟩

end LeaseClaimSpin
