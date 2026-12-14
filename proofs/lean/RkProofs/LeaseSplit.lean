import RkProofs.LeaseCycle

/- One AP, projecting the HELD and PID stores separately. A sole AP control
flow publishes, returns and leaves in program order; SCHED excludes reclaim
while publishing. The slot update is one guarded operation. This does not
model compiler lowering, interrupt reentry or the locking protocol itself. -/
namespace RkProofs.LeaseSplit
open LeaseCycle
inductive Phase where
  | idle | publishing | running | clearing | leaving
  deriving DecidableEq

structure Cpu (α : Type) where
  phase : Phase
  want : Bool
  slot : Option α

variable {α : Type}

def held (p : Phase) := decide (p ≠ .idle)
def pidLive (p : Phase) := decide (p = .running ∨ p = .clearing)

/-- Linearize admission at HELD publication, and handback at deposit or
locked return, not at the later PID clear. -/
def view (c : Cpu α) : State α :=
  ⟨decide (c.phase = .publishing ∨ c.phase = .running), held c.phase, c.want, c.slot⟩

inductive Edge : Cpu α → List (Op α) → Cpu α → Prop where
  | reserve : Edge ⟨.idle,false,none⟩ [.admit] ⟨.publishing,false,none⟩
  | publish : Edge ⟨.publishing,false,none⟩ [] ⟨.running,false,none⟩
  | request {p w x} (b : Bool) : p ≠ .publishing →
      Edge ⟨p,w,x⟩ [.request b] ⟨p,b,x⟩
  | deposit {x} (v : α) : Edge ⟨.running,true,x⟩ [.deposit v]
      ⟨.clearing,true,(LeaseSlot.deposit x v).2⟩
  | locked {x} : Edge ⟨.running,false,x⟩ [.lockedReturn] ⟨.clearing,false,x⟩
  | clear {x w} : Edge ⟨.clearing,w,x⟩ [] ⟨.leaving,w,x⟩
  | leave {x w} : Edge ⟨.leaving,w,x⟩ [.depart] ⟨.idle,w,x⟩
  | consume {x} : Edge ⟨.idle,false,x⟩ [.reclaim] ⟨.idle,false,none⟩

theorem sim {s t : Cpu α} {ops} (e : Edge s ops t) :
    ops.foldl step (view s) = view t := by
  cases e <;> rfl

inductive History : Cpu α → List (Op α) → Prop where
  | boot : History ⟨.idle,false,none⟩ []
  | more {s t ops suffix} : History s ops → Edge s suffix t → History t (ops ++ suffix)

theorem refines {s : Cpu α} {ops} (h : History s ops) : run ops = view s := by
  induction h with
  | boot => rfl
  | more _ e ih =>
    unfold run at *
    rw [List.foldl_append, ih, sim e]

/-- A nonzero PID alone is insufficient: it remains visible after deposit.
Only the running program point can start a new merge. -/
theorem beforeDeposit {s : Cpu α} {ops} (h : History s ops) (atMerge : s.phase = .running)
    (v : α) : LeaseSlot.deposit s.slot v = (true, some v) := by
  have active : (run ops).active = true := by rw [refines h]; simp [view, atMerge]
  have eq := active_slot_empty ops active
  rw [refines h] at eq
  change s.slot = none at eq
  rw [eq, LeaseSlot.deposit_empty]

theorem pendingPid (v : α) : ∃ s : Cpu α, History s [.admit, .request true, .deposit v] ∧
    pidLive s.phase = true ∧ held s.phase = true ∧ s.slot = some v ∧ (view s).active = false := by
  have a := History.more (α := α) .boot .reserve
  have b := History.more a .publish
  have c := History.more b (.request true (by decide))
  exact ⟨_, .more c (.deposit v), rfl, rfl, rfl, rfl⟩
end RkProofs.LeaseSplit

namespace RkProofs.LeaseSplit

/-- Count phase changes, not time or CPU instructions. A request may be
    observed late, including after ordinary handback. No fairness assumed. -/
def remaining : Phase → Nat
  | .idle => 0
  | .leaving => 1
  | .clearing => 2
  | .running => 3
  | .publishing => 4

variable {α : Type}

/-- Until finish, WANT stays set. Repeated requests and stuttering do not
    count as AP progress. The request excludes the publication window. -/
inductive Window : Cpu α → Nat → Cpu α → Prop where
  | start {s} : s.want = true → s.phase ≠ .publishing → Window s 0 s
  | more {s t u ops n} : Window s n t → Edge t ops u → u.want = true →
      Window s (n + if t.phase = u.phase then 0 else 1) u

theorem window_balance {s t : Cpu α} {n} (w : Window s n t) :
    s.phase ≠ .publishing ∧ t.want = true ∧ t.phase ≠ .publishing ∧
    remaining t.phase + n = remaining s.phase ∧
    (s.phase ≠ .running → t.slot = s.slot) := by
  induction w with
  | start want phase => exact ⟨phase, want, phase, by simp, fun _ => rfl⟩
  | @more t u ops n _ edge want ih =>
    obtain ⟨start, pending, ready, balance, keep⟩ := ih
    refine ⟨start, ?_⟩
    cases edge with
    | request => exact ⟨want, ready, by simpa using balance, keep⟩
    | deposit v =>
      refine ⟨want, by simp, ?_, ?_⟩
      · simp [remaining] at balance ⊢; omega
      · intro late
        cases hs : s.phase <;> simp_all [remaining] <;> omega
    | clear | leave =>
      refine ⟨want, by simp, ?_, keep⟩
      simp [remaining] at balance ⊢; omega
    | reserve | publish | locked | consume => simp at pending

theorem window_settled {s t : Cpu α} {n} (w : Window s n t) :
    n ≤ 3 ∧ (held t.phase = false ↔ n = remaining s.phase) := by
  obtain ⟨start, _, _, balance, _⟩ := window_balance w
  cases hs : s.phase <;> cases ht : t.phase <;>
    simp [hs, ht, remaining, held] at start balance ⊢ <;> omega

end RkProofs.LeaseSplit

namespace RkProofs.LeaseSplit

/-- The bound is attained. A second request does not advance the AP. -/
theorem three_changes {α : Type} (v : α) :
    Window ⟨.running,true,none⟩ 3 ⟨.idle,true,some v⟩ := by
  have a : Window (α := α) ⟨.running,true,none⟩ 0 ⟨.running,true,none⟩ :=
    .start rfl (by simp)
  have b := Window.more a (.request true (by simp)) rfl
  have c := Window.more b (.deposit v) rfl
  have d := Window.more c .clear rfl
  exact Window.more d .leave rfl

end RkProofs.LeaseSplit

namespace RkProofs.LeaseSplit
variable {α : Type}

/-- Local projection of a shared schedule, padded by stutters after the
    AP settles. The window ends before finish clears the request. -/
structure RecallTrace (s : Nat → Cpu α) : Prop where
  pending : ∀ k, (s k).want = true
  ready : (s 0).phase ≠ .publishing
  step : ∀ k, s (k+1) = s k ∨ ∃ ops, Edge (s k) ops (s (k+1))

theorem RecallTrace.prefix {s : Nat → Cpu α} (h : RecallTrace s) (k : Nat) :
    ∃ n, Window (s 0) n (s k) := by
  induction k with
  | zero => exact ⟨0, .start (h.pending 0) h.ready⟩
  | succ k ih =>
    obtain ⟨n, w⟩ := ih
    rcases h.step k with eq | ⟨ops, edge⟩
    · exact ⟨n, eq.symm ▸ w⟩
    · exact ⟨_, .more w edge (h.pending _)⟩

theorem RecallTrace.monotone {s : Nat → Cpu α} (h : RecallTrace s) {i j : Nat} (le : i ≤ j) :
    remaining (s j).phase ≤ remaining (s i).phase := by
  induction le with
  | refl => exact Nat.le_refl _
  | @step j _ ih =>
    rcases h.step j with eq | ⟨ops, edge⟩
    · rw [eq]; exact ih
    · obtain ⟨_, w⟩ := h.prefix j
      have a := (window_balance w).2.2.2.1
      have b := (window_balance (.more w edge (h.pending _))).2.2.2.1
      change remaining (s (j+1)).phase ≤ remaining (s i).phase
      omega

/-- B is a bound in shared schedule steps on leaving a nonidle phase,
    not a bound on raw ticks or instructions. It is an explicit premise. -/
def Responsive (s : Nat → Cpu α) (B : Nat) : Prop :=
  ∀ k, (s k).phase ≠ .idle → ∃ j, k < j ∧ j ≤ k + B ∧ (s j).phase ≠ (s k).phase

theorem deadline {s : Nat → Cpu α} (h : RecallTrace s) {B : Nat} (fair : Responsive s B)
    (n k stop : Nat) (rank : remaining (s k).phase ≤ n) (budget : k + n * B ≤ stop) :
    held (s stop).phase = false := by
  induction n generalizing k with
  | zero =>
    have le := h.monotone (i := k) (j := stop) (by omega)
    cases eq : (s stop).phase <;> simp [eq, remaining, held] at le rank ⊢ <;> omega
  | succ n ih =>
    rw [Nat.succ_mul] at budget
    by_cases idle : (s k).phase = .idle
    · apply ih k _ (by omega)
      simp [idle, remaining]
    obtain ⟨j, lt, bound, changed⟩ := fair k idle
    have le := h.monotone (Nat.le_of_lt lt)
    apply ih j _ (by omega)
    cases a : (s k).phase <;> cases b : (s j).phase <;>
      simp [a, b, remaining] at changed le rank ⊢ <;> omega

theorem all_settled {N B : Nat} (runs : Fin N → Nat → Cpu α)
    (valid : ∀ i, RecallTrace (runs i)) (fair : ∀ i, Responsive (runs i) B) :
    ∀ i, held (runs i (3 * B)).phase = false := by
  intro i
  apply deadline (valid i) (fair i) 3 0 _ _ (by simp)
  have ready := (valid i).ready
  cases eq : (runs i 0).phase <;> simp [eq, remaining] at ready ⊢

end RkProofs.LeaseSplit

namespace RkProofs.LeaseSplit

private def prompt : Nat → Cpu Unit
  | 0 => ⟨.running,true,none⟩
  | 1 => ⟨.clearing,true,some ()⟩
  | 2 => ⟨.leaving,true,some ()⟩
  | _ => ⟨.idle,true,some ()⟩

/-- Two steps do not suffice even with a response every step. -/
theorem tight : ∃ s : Nat → Cpu Unit, RecallTrace s ∧ Responsive s 1 ∧
    held (s 2).phase = true ∧ held (s 3).phase = false := by
  refine ⟨prompt, ⟨?_, by simp [prompt], ?_⟩, ?_, rfl, rfl⟩
  · intro k
    match k with | 0 | 1 | 2 | _+3 => rfl
  · intro k
    match k with
    | 0 => exact .inr ⟨_, Edge.deposit ()⟩
    | 1 => exact .inr ⟨_, Edge.clear⟩
    | 2 => exact .inr ⟨_, Edge.leave⟩
    | _+3 => exact .inl rfl
  · intro k live
    refine ⟨k+1, Nat.lt_succ_self _, Nat.le_refl _, ?_⟩
    match k with | 0 | 1 | 2 | _+3 => simp [prompt] at live ⊢

/-- Mere persistence of WANT cannot rule out starvation. -/
theorem starved : ∃ s : Nat → Cpu Unit, RecallTrace s ∧ ∀ k, held (s k).phase = true := by
  exact ⟨fun _ => ⟨.running,true,none⟩, ⟨fun _ => rfl, by simp, fun _ => .inl rfl⟩, fun _ => rfl⟩

end RkProofs.LeaseSplit

namespace RkProofs.LeaseSplit

/-- Each local clock starts when its own recall becomes effective. The waiter
    can poll CPUs at different times. Bounded read lag is an assumption, not
    a consequence of Acquire, and this window excludes reuse of the slot. -/
theorem observed_clear {N last B lag : Nat} (runs : Fin N → Nat → Cpu α)
    (issue bound poll : Fin N → Nat) (observed : Fin N → Bool)
    (valid : ∀ i, RecallTrace (runs i)) (fair : ∀ i, Responsive (runs i) (bound i))
    (issued : ∀ i, issue i ≤ last) (bounded : ∀ i, bound i ≤ B)
    (late : ∀ i, last + 3 * B + lag ≤ poll i)
    (visible : ∀ i, ∃ r, poll i ≤ r + lag ∧ r ≤ poll i ∧
      observed i = held (runs i (r - issue i)).phase) :
    ∀ i, observed i = false := by
  intro i
  obtain ⟨r, fresh, _, sample⟩ := visible i
  rw [sample]
  have a := issued i
  have b := bounded i
  have c := late i
  apply deadline (valid i) (fair i) 3 0 _ _ (by omega)
  have ready := (valid i).ready
  cases eq : (runs i 0).phase <;> simp [eq, remaining] at ready ⊢

/-- At issue + 3 the actual slot can be clear but a one-step-old read
    still sees HELD. Likewise counting from a peer issued one step earlier
    leaves this CPU active even with a fresh read. -/
theorem delayed_sample (issue : Nat) :
    ∃ s : Nat → Cpu Unit, RecallTrace s ∧ Responsive s 1 ∧
      held (s (issue + 3 - issue)).phase = false ∧
      held (s (issue + 3 - 1 - issue)).phase = true := by
  obtain ⟨s, v, f, early, done⟩ := tight
  refine ⟨s, v, f, ?_, ?_⟩
  · rwa [show issue + 3 - issue = 3 by omega]
  · rwa [show issue + 3 - 1 - issue = 2 by omega]

end RkProofs.LeaseSplit
