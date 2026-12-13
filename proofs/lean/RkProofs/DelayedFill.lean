import FormLang.X86

namespace DelayedFill
open FormLang.X86

/-- One speculative translation result. The epoch is an unbounded ghost
identifier for a local invalidation interval, not a hardware register.
Only the TLB insertion is delayed; memory side effects are not replayed. -/
structure Pending where
  epoch : Nat
  tag : Nat
  page : Nat
  word : Nat

def issue (s : MSt) (epoch va : Nat) (wr : Bool) : Option Pending :=
  let r := walkFrom s va
  match r.1 with
  | none => none
  | some l =>
    if allowed s wr l.w l.u l.pk then
      some ⟨epoch, if l.g then GTAG else pcid s, vpn va,
        enc l (wr || dBit (r.2.2 l.addr))⟩
    else none

def insert (s : MSt) (p : Pending) : MSt :=
  { s with tlb := fun q v => if q = p.tag ∧ v = p.page then some p.word else s.tlb q v }

/-- Explicit cancellation assumption: a local full flush must prevent
installation of any result issued before the flush. -/
def complete (s : MSt) (now : Nat) (p : Pending) : MSt :=
  if now = p.epoch then insert s p else s

theorem issued (s : MSt) (e va : Nat) (wr : Bool) (p : Pending)
    (h : issue s e va wr = some p) :
    p.epoch = e ∧ (insert s p).tlb = (xmiss s va wr).2.1 := by
  unfold issue at h
  cases hw : (walkFrom s va).1 with
  | none => simp [hw] at h
  | some l =>
    by_cases ok : allowed s wr l.w l.u l.pk = true
    · simp [hw, ok] at h
      subst p
      simp [insert, xmiss, hw, ok]
    · simp [hw, ok] at h

theorem cancelled (s t : MSt) (e now va : Nat) (wr : Bool) (p : Pending)
    (h : issue s e va wr = some p) (later : e < now) : complete t now p = t := by
  simp [complete, (issued s e va wr p h).1, Nat.ne_of_gt later]
end DelayedFill
