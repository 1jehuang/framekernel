import Std

/-!
Manual projection of hal/nvme.rs ControllerClaim within one boot. Segment zero,
u8 bus and validated dev < 32, func < 8. Assume atomic word RMWs linearize
(return old bit, change only the addressed bit), no other writers or resets,
and Rust linear ownership: Drop and forget consume a live token exactly once.
An absent Option has no destructor effect. We do not prove the Rust refinement,
ordering of other memory, or that DMA failures trigger the right retirement path.
-/
namespace RkProofs.NvmeClaim

structure Requester where
  bus : BitVec 8
  dev : BitVec 5
  fnc : BitVec 3

def rid (r : Requester) : BitVec 16 :=
  (r.bus.zeroExtend 16 <<< 8) ||| (r.dev.zeroExtend 16 <<< 3) ||| r.fnc.zeroExtend 16

def index (r : Requester) := ((rid r).toNat / 64, (rid r).toNat % 64)

theorem bounded (r : Requester) : (index r).1 < 1024 ∧ (index r).2 < 64 := by
  have := (rid r).isLt
  unfold index
  omega

theorem unique (r s : Requester) (h : index r = index s) : r = s := by
  simp only [index, Prod.mk.injEq] at h
  have e : rid r = rid s := by apply BitVec.eq_of_toNat_eq; omega
  cases r; cases s
  simp only [Requester.mk.injEq]
  simp only [rid] at e
  bv_decide

-- Ghost count tracks issued but not consumed tokens independently of the bit.
structure Cell where
  bit : Bool
  tokens : Nat
  lost : Bool

inductive Op where | acquire | drop | forget

def update (c : Cell) : Op → Cell
  | .acquire => { c with bit := true, tokens := c.tokens + (if c.bit then 0 else 1) }
  | .drop => if c.tokens = 0 then c else { c with bit := false, tokens := c.tokens - 1 }
  | .forget => if c.tokens = 0 then c else { c with lost := true, tokens := c.tokens - 1 }

-- Project a global interleaving onto any one requester, including same-word peers.
abbrev Event := Requester × Op

def step (r : Requester) (c : Cell) (e : Event) :=
  if index r = index e.1 then update c e.2 else c

def free : Cell := ⟨false, 0, false⟩
def held : Cell := ⟨true, 1, false⟩
def quarantined : Cell := ⟨true, 0, true⟩

theorem independent (r s : Requester) (h : r ≠ s) (c : Cell) (op : Op) :
    step r c (s, op) = c := ite_eq_right (fun e => h (unique r s e))

theorem exclusive (r : Requester) (events : List Event) :
    let c := events.foldl (step r) free
    c = free ∨ c = held ∨ c = quarantined := by
  suffices ∀ c, (c = free ∨ c = held ∨ c = quarantined) →
      let d := events.foldl (step r) c
      d = free ∨ d = held ∨ d = quarantined from this free (.inl rfl)
  induction events with
  | nil => exact fun _ h => h
  | cons e es ih =>
    intro c hc
    apply ih
    unfold step
    split
    · rcases hc with h | h | h <;> subst c <;> cases e.2 <;>
        simp [update, free, held, quarantined]
    · exact hc

theorem irreversible (r : Requester) (before after : List Event)
    (live : before.foldl (step r) free = held) :
    (before ++ [(r, Op.forget)] ++ after).foldl (step r) free = quarantined := by
  have stable (e : Event) : step r quarantined e = quarantined := by
    unfold step
    split
    · cases e.2 <;> rfl
    · rfl
  simp only [List.foldl_append, List.foldl_cons, List.foldl_nil, live]
  have lose : step r held (r, Op.forget) = quarantined := by simp [step]; rfl
  rw [lose]
  induction after with
  | nil => rfl
  | cons e es ih => rw [List.foldl_cons, stable, ih]

-- Model Drop's sticky &= over fixed queues, optional probe, then bulk.
-- Each Boolean is the release result for one page, not a hardware claim.
def finish (acked : Bool) (pages : List Bool) : Op :=
  if acked && pages.foldl (fun ok page => ok && page) true then .drop else .forget

theorem lostPage (r : Requester) (before after : List Event)
    (live : before.foldl (step r) free = held) (acked : Bool) (prior suffix : List Bool) :
    (before ++ [(r, finish acked (prior ++ false :: suffix))] ++ after).foldl (step r) free = quarantined := by
  have sticky : suffix.foldl (fun ok page => ok && page) false = false := by
    induction suffix with
    | nil => rfl
    | cons b bs ih => simpa only [List.foldl_cons, Bool.false_and] using ih
  have lost : finish acked (prior ++ false :: suffix) = .forget := by
    simp [finish, List.foldl_append, sticky]
  rw [lost]
  exact irreversible r before after live

end RkProofs.NvmeClaim
