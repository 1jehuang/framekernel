import RkProofs.LeaseSpin

/- One FRAME_ALLOC-protected frame projected onto Form's Y. Start just after
   deferral and stop before reuse. Assume faithful encoding, one linearizing
   store per count change, and the Spin protocol. A successful drop denotes
   one authorized unpin, not a claim about physical device invalidation. -/
namespace DmaDrainSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin

inductive Trace (decode : Nat → Nat) : State → State → Nat → Nat → Prop where
  | startAt (s) : Trace decode s s 0 0
  | other {s t u k r} : Trace decode s t k r → Move t u → decode u.value = decode t.value →
      Trace decode s u k r
  | drop {s t f : State} {k r i th m v} : Trace decode s t k r → t.pc i = .held →
      Inspect i t f → (hi : i < f.hw.ths.length) →
      Act f.hw.ths[i] f.hw.mem (f.pc i) f.value th m .held v →
      decode (load t i) = decode v + 1 →
      Trace decode s (advance f i th m .held v) (k+1)
        (r + if decode (load t i) = 1 then 1 else 0)

theorem serial {decode s t k r} (tr : Trace decode s t k r) (init : Inv s)
    (live : 0 < decode s.value) : Inv t ∧ decode t.value + k = decode s.value ∧
    r = if k = decode s.value then 1 else 0 := by
  induction tr with
  | startAt => exact ⟨init, by omega, by split <;> omega⟩
  | other _ move eq ih => exact ⟨step_inv ih.1 move, by have count := ih.2.1; omega, ih.2.2⟩
  | @drop t f k r i th m v _ held path hi act change ih =>
    obtain ⟨_, valid, _, _⟩ := guarded path ih.1 held
    refine ⟨step_inv valid (.cpu hi act), ?_⟩
    have seen : load t i = t.value := publication ih.1 held
    rw [seen] at change ⊢
    change decode v + (k+1) = _ ∧ _
    obtain ⟨_, count, retries⟩ := ih
    split at retries <;> split <;> split <;> omega

theorem visible {decode s t k r i} (tr : Trace decode s t k r) (init : Inv s)
    (live : 0 < decode s.value) (held : t.pc i = .held) :
    decode (load t i) + k = decode s.value ∧ r = if decode (load t i) = 0 then 1 else 0 := by
  obtain ⟨inv, count, retries⟩ := serial tr init live
  unfold load
  rw [publication inv held]
  split at retries <;> split <;> omega
end DmaDrainSpin
