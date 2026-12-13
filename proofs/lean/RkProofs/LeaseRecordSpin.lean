import RkProofs.LeaseSpin
import RkProofs.FormMigration

/- Project one process's record list onto the protected Form word Y. Each
   list mutation linearizes at a single issued write. The split at removal,
   lock protocol, and mapping of the Rust vector to a word are premises.
   The inspected value need not equal physical memory while stores buffer. -/
namespace LeaseRecordSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin LeaseMigration

abbrev Records := List (Nat × Nat)
inductive Edit : Records → Records → Prop where
  | lend {rs cpu tid} : (∀ r ∈ rs, r.1 ≠ cpu ∧ r.2 ≠ tid) → Edit rs (rs ++ [(cpu, tid)])
  | take {pre post r} : Edit (pre ++ r :: post) (survivors pre post)
  | clear {rs} : Edit rs []

inductive Trace (decode : Nat → Records) : State → State → Prop where
  | beginAt (s) : Trace decode s s
  | unchanged {s t u : State} : Trace decode s t → Move t u → u.value = t.value → Trace decode s u
  | commit {s t f : State} {i th m v} : Trace decode s t → t.pc i = .held →
      Inspect i t f → (hi : i < f.hw.ths.length) →
      Act f.hw.ths[i] f.hw.mem (f.pc i) f.value th m .held v →
      Edit (decode (load t i)) (decode v) → Trace decode s (advance f i th m .held v)

theorem linearizes {decode : Nat → Records} {t f : State} {i v : Nat} (inv : Inv t) (held : t.pc i = .held)
    (path : Inspect i t f) (edit : Edit (decode (load t i)) (decode v)) :
    Inv f ∧ f.value = t.value ∧ Edit (decode f.value) (decode v) := by
  obtain ⟨_, valid, _, stable⟩ := guarded path inv held
  refine ⟨valid, stable, ?_⟩
  unfold load at edit
  rw [publication inv held] at edit
  rw [stable]
  exact edit

theorem serializes {decode s t} (trace : Trace decode s t) (init : Inv s)
    (empty : decode s.value = []) : Inv t ∧ Reachable (decode t.value) := by
  induction trace with
  | beginAt => exact ⟨init, empty.symm ▸ Reachable.empty⟩
  | unchanged _ move eq ih => exact ⟨step_inv ih.1 move, eq.symm ▸ ih.2⟩
  | @commit t f i th m v _ held path hi act edit ih =>
    obtain ⟨valid, stable, applied⟩ := linearizes ih.1 held path edit
    refine ⟨step_inv valid (.cpu hi act), ?_⟩
    rw [stable] at applied
    have current := ih.2
    change Reachable (decode v)
    generalize decode t.value = rs at current applied
    generalize decode v = next at applied ⊢
    cases applied with
    | lend guard => exact .lend current guard
    | take => exact .take current
    | clear => exact .empty
theorem visible_unique {decode s t i} (trace : Trace decode s t) (init : Inv s)
    (empty : decode s.value = []) (held : t.pc i = .held) :
    ((decode (load t i)).map Prod.fst).Nodup ∧ ((decode (load t i)).map Prod.snd).Nodup := by
  obtain ⟨valid, history⟩ := serializes trace init empty
  unfold load
  rw [publication valid held]
  exact ⟨projection history _ (.inl rfl), projection history _ (.inr rfl)⟩
end LeaseRecordSpin
