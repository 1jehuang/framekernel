import RkProofs.RustSidedoorOps
import RkProofs.RustLink

set_option linter.unusedSimpArgs false

namespace FormLang.RustLink2
open FormLang FormLang.RustGen

def run {α : Type} (f : M α) (s : W) : Except Nat α × W := f.run.run s

/-- Partial correctness for `Ok` returns. -/
def Triple {α : Type} (P : W → Prop) (f : M α) (Q : α → W → Prop) : Prop :=
  ∀ s a s', P s → run f s = (.ok a, s') → Q a s'

theorem run_bind {α β : Type} (x : M α) (f : α → M β) (s : W) :
    run (x >>= f) s = match run x s with
      | (.ok a, s') => run (f a) s'
      | (.error e, s') => (.error e, s') := by
  simp only [run, ExceptT.run_bind, StateT.run_bind]
  rcases x.run.run s with ⟨r, s'⟩
  cases r <;> rfl

theorem t_bind {α β : Type} {P : W → Prop} {R : α → W → Prop} {Q : β → W → Prop}
    {x : M α} {f : α → M β} (hx : Triple P x R) (hf : ∀ a, Triple (R a) (f a) Q) :
    Triple P (x >>= f) Q := by
  intro s b s' hp h
  rw [run_bind] at h
  rcases e : run x s with ⟨r, s1⟩
  rw [e] at h
  cases r with
  | error => simp at h
  | ok a => exact hf a s1 b s' (hx s a s1 hp e) h

theorem t_pure {α : Type} {Q : α → W → Prop} (a : α) : Triple (Q a) (pure a) Q := by
  intro s b s' hp h; simp [run, pure, ExceptT.pure, ExceptT.run, ExceptT.mk, StateT.run, StateT.pure] at h
  obtain ⟨rfl, rfl⟩ := h; exact hp

@[simp] theorem run_get (s : W) : run (get : M W) s = (.ok s, s) := rfl
@[simp] theorem run_set (s t : W) : run (set t : M Unit) s = (.ok (), t) := rfl
@[simp] theorem run_modify (f : W → W) (s : W) : run (modify f : M Unit) s = (.ok (), f s) := rfl
@[simp] theorem run_throw {α : Type} (e : Nat) (s : W) : run (throw e : M α) s = (.error e, s) := rfl
@[simp] theorem run_pure {α : Type} (a : α) (s : W) : run (pure a : M α) s = (.ok a, s) := rfl

theorem run_ite {α : Type} (c : Prop) [Decidable c] (x y : M α) (s : W) :
    run (if c then x else y) s = if c then run x s else run y s := by
  split <;> rfl

theorem restore_owner_only {cap : SideCap} {tok : Tok} {s s' : W} {a : Unit}
    (h : run (restore cap tok) s = (.ok a, s')) :
    s.dom.tenant = tok.owner ∧ check s.kern cap tok.owner R_RESTORE = true := by
  simp only [restore, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  by_cases hc : check s.kern cap tok.owner R_RESTORE = true
  · by_cases ht : s.dom.tenant = tok.owner
    · exact ⟨ht, hc⟩
    · simp [hc, ht] at h
  · simp [hc] at h

/-! ## Cost effects: an `Ok` run of `f` only adds `c` to the meter. -/

def Eff {α : Type} (f : M α) (c : Cost Res) : Prop :=
  ∀ s a s', run f s = (.ok a, s') → s' = { s with spent := s.spent + c }

theorem eff_pure {α : Type} (a : α) : Eff (pure a : M α) 0 := by
  intro s b s' h; simp at h; obtain ⟨-, rfl⟩ := h; simp [Cost.add_zero]

theorem eff_bind {α β : Type} {x : M α} {f : α → M β} {c1 c2 : Cost Res}
    (hx : Eff x c1) (hf : ∀ a, Eff (f a) c2) : Eff (x >>= f) (c1 + c2) := by
  intro s b s' h
  rw [run_bind] at h
  rcases e : run x s with ⟨r, s1⟩
  rw [e] at h
  cases r with
  | error => simp at h
  | ok a =>
    have h1 := hx s a s1 e
    have h2 := hf a s1 b s' h
    subst h1; rw [h2]; simp [Cost.add_assoc]

theorem eff_call (c : MCall) : Eff (call c) (charge c) := by
  intro s a s' h
  unfold call at h
  cases c <;> simp only [run_bind, run_get, run_set, run_throw, run_pure, run_ite] at h <;>
    (repeat' split at h) <;> simp_all

theorem scale_succ (c : Cost Res) (n : Nat) : scale c (n + 1) = scale c n + c := by
  apply Cost.ext; funext x; simp [scale, Nat.mul_succ]

theorem scale_zero (c : Cost Res) : scale c 0 = 0 := by
  apply Cost.ext; funext x; simp [scale]

theorem eff_forN {f : Nat → M Unit} {c : Cost Res} (hf : ∀ i, Eff (f i) c) :
    ∀ n, Eff (forN n f) (scale c n)
  | 0 => by rw [scale_zero]; exact eff_pure ()
  | n + 1 => by rw [scale_succ]; exact eff_bind (eff_forN hf n) (fun _ => hf n)

theorem eff_cast {α : Type} {f : M α} {c d : Cost Res} (h : Eff f c) (e : c = d) : Eff f d := e ▸ h

/-- **Extracted `linux_run` costs exactly `linuxPrice`** (the generated price table). -/
theorem linuxRunM_eff (op : LinuxOp) (b : Nat) : Eff (linuxRunM op b) (linuxPrice op) := by
  cases op <;> simp only [linuxRunM, linuxPrice]
  · exact eff_cast (eff_bind (eff_forN (fun _ => eff_bind (eff_call _) (fun _ => eff_call _)) _)
      (fun _ => eff_pure ())) (by simp [charge, Cost.add_zero])
  · exact eff_cast (eff_bind (eff_forN (fun _ => eff_call _) _)
      (fun _ => eff_bind (eff_call _) (fun _ => eff_pure ()))) (by simp [charge, Cost.add_zero])
  · exact eff_cast (eff_bind (eff_forN (fun _ => eff_call _) _)
      (fun _ => eff_bind (eff_call _) (fun _ => eff_pure ()))) (by simp [charge, Cost.add_zero])
  · exact eff_cast (eff_bind (eff_call _) (fun _ => eff_pure ())) (by simp [charge, Cost.add_zero])

/-! ## Visibility ACL and budget (from extracted `cas_map` / `TenantBudget::charge`) -/

theorem budgetCharge_ok {n : Nat} {s s' : W} {a : Unit}
    (h : run (budgetCharge n) s = (.ok a, s')) :
    s'.bud.used = s.bud.used + n ∧ s'.bud.used ≤ s'.bud.max ∧ s'.bud.used < U64 ∧
      s'.bud.max = s.bud.max ∧ s'.bud.tenant = s.bud.tenant ∧ s'.dom = s.dom := by
  simp only [budgetCharge, run_bind, run_get, run_set, run_throw, run_ite] at h
  split at h
  · simp at h; obtain ⟨-, rfl⟩ := h; simp; omega
  · simp at h

theorem budgetCharge_err_unchanged {n e : Nat} {s s' : W}
    (h : run (budgetCharge n) s = (.error e, s')) : s' = s ∧ e = EDQUOT := by
  simp only [budgetCharge, run_bind, run_get, run_set, run_throw, run_ite] at h
  split at h <;> simp at h; exact ⟨h.2.symm, h.1.symm⟩

/-- Frame: an `Ok` meter call leaves domain, budget, kernel untouched. -/
theorem call_frame {c : MCall} {s s' : W} {a : Unit} (h : run (call c) s = (.ok a, s')) :
    s'.dom = s.dom ∧ s'.bud = s.bud ∧ s'.kern = s.kern := by
  rw [eff_call c s a s' h]; simp

theorem forN_call_frame {c : MCall} : ∀ (n : Nat) {s s' : W} {a : Unit},
    run (forN n fun _ => call c) s = (.ok a, s') → s'.dom = s.dom ∧ s'.bud = s.bud ∧ s'.kern = s.kern := by
  intro n s s' a h
  rw [eff_forN (fun _ => eff_call c) n s a s' h]; simp

/-- **`share_public_only` from the code:** `cas_map` succeeds only for the caller's
own budget, with a valid right, on a public blob or one private to the caller. -/
theorem casMap_acl {cap : SideCap} {vis : Vis} {n b : Nat} {s s' : W} {a : Unit}
    (h : run (casMap cap vis n b) s = (.ok a, s')) :
    check s.kern cap s.dom.tenant R_CAS_MAP = true ∧ s.bud.tenant = s.dom.tenant ∧
      (vis = .Public ∨ vis = .Private s.dom.tenant) := by
  simp only [casMap, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  by_cases hc : check s.kern cap s.dom.tenant R_CAS_MAP = true
  · by_cases ht : s.bud.tenant = s.dom.tenant
    · refine ⟨hc, ht, ?_⟩
      cases vis with
      | Public => exact .inl rfl
      | Private t =>
        by_cases hv : t = s.dom.tenant
        · exact .inr (by rw [hv])
        · simp [hc, ht, hv, run_bind, run_get, run_ite] at h
    · simp [hc, ht] at h
  · simp [hc] at h

/-- **`quota_bounds_aware` from the code:** a successful `cas_map` of `n` frames
charges exactly `n` to the caller's budget and never exceeds `max` (nor u64). -/
theorem chargeMap_budget {n : Nat} {s s' : W} {a : Unit}
    (h : run (do budgetCharge n; forN n fun _ => call .map4k) s = (.ok a, s')) :
    s'.bud.used = s.bud.used + n ∧ s'.bud.used ≤ s'.bud.max ∧ s'.bud.used < U64 := by
  rw [run_bind] at h
  rcases e1 : run (budgetCharge n) s with ⟨r1, s1⟩
  rw [e1] at h
  cases r1 with
  | error => simp at h
  | ok u =>
    obtain ⟨h1, h2, h3, -, -, -⟩ := budgetCharge_ok e1
    have hf := (forN_call_frame n h).2.1
    rw [hf]; exact ⟨h1, h2, h3⟩

/-- **`quota_bounds_aware` from the code:** a successful `cas_map` of `n` frames
charges exactly `n` to the caller's budget and never exceeds `max` (nor u64). -/
theorem casMap_budget {cap : SideCap} {vis : Vis} {n b : Nat} {s s' : W} {a : Unit}
    (h : run (casMap cap vis n b) s = (.ok a, s')) :
    s'.bud.used = s.bud.used + n ∧ s'.bud.used ≤ s'.bud.max ∧ s'.bud.used < U64 := by
  obtain ⟨hc, ht, hv⟩ := casMap_acl h
  simp only [casMap, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  rcases hv with rfl | rfl <;> simp [hc, ht, run_bind, run_get, run_ite] at h <;>
    exact chargeMap_budget (by rw [run_bind]; exact h)

/-! ## Flush discipline and snapshot cost (extracted `drain` / `unmap_deferred` / `snapshot`) -/

/-- Extracted `drain` replaces the hand mirror `RustLink.drainCost`. -/
theorem drain_ok {s s' : W} {a : Unit} (h : run drain s = (.ok a, s')) :
    s'.spent = s.spent + RustLink.drainCost s.dom.pending s.dom.cross_pending ∧
      s'.dom.pending = 0 ∧ s'.dom.cross_pending = false ∧ s'.dom.tenant = s.dom.tenant ∧
      s'.dom.unaware_threads = s.dom.unaware_threads ∧ s'.bud = s.bud ∧ s'.kern = s.kern := by
  simp only [drain, run_bind, run_get, run_modify, run_pure, run_ite] at h
  by_cases hc : (s.dom.pending != 0 || s.dom.cross_pending) = true
  · simp only [hc, ite_true] at h
    rcases e : run (call .flush) s with ⟨r, s1⟩
    rw [e] at h
    cases r with
    | error => simp at h
    | ok u =>
      have := eff_call _ s u s1 e
      simp at h; obtain ⟨-, rfl⟩ := h; subst this
      simp at hc
      simp [RustLink.drainCost, charge]; rw [ite_eq_left_iff.mpr (fun h' => absurd hc h')]
  · simp only [hc] at h; simp at h; obtain ⟨-, rfl⟩ := h
    simp at hc
    simp [RustLink.drainCost, hc, Cost.add_zero]

/-- **`cross_tenant_flush_unskippable` / `unaware_always_flushes` from the code:**
a successful `unmap_deferred` defers (returns `true`) only when the range is not
shared cross-tenant and no unaware thread exists. -/
theorem unmapDeferred_defers_only_safe {cap : SideCap} {sh : Bool} {n b : Nat} {s s' : W}
    (h : run (unmapDeferred cap sh n b) s = (.ok true, s')) :
    sh = false ∧ s.dom.unaware_threads = 0 := by
  simp only [unmapDeferred, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  by_cases hc : check s.kern cap s.dom.tenant R_DEFER_FLUSH = true
  · simp only [hc] at h; simp at h
    rcases e : run (forN n fun _ => call .unmap4k) s with ⟨r, s1⟩
    rw [e] at h
    cases r with
    | error => simp at h
    | ok u =>
      have hd := (forN_call_frame n e).1
      simp [run_bind, run_get, run_ite, hd] at h
      by_cases hx : sh = true ∨ ¬ (mayDefer s.dom.unaware_threads = true)
      · exfalso
        have hx' : sh = true ∨ mayDefer s.dom.unaware_threads = false := by simpa using hx
        split at h
        · split at h <;> simp at h
        · exact absurd hx' ‹_›
      · simp at hx; simp [mayDefer] at hx; exact ⟨by simpa using hx.1, hx.2⟩
  · simp [hc] at h

/-- **`snapshot_o1` from the code:** a successful snapshot costs exactly
`drainCost + SNAPSHOT_ROOT` (independent of workspace size), bumps `root_gen`
without u64 overflow, and the token is owned by the caller's tenant. -/
theorem snapshot_ok {cap : SideCap} {s s' : W} {t : Tok} (h : run (snapshot cap) s = (.ok t, s')) :
    s'.spent = s.spent + RustLink.snapshotCost s.dom.pending s.dom.cross_pending ∧
      s'.kern.root_gen = s.kern.root_gen + 1 ∧ s'.kern.root_gen < U64 ∧
      t.owner = s.dom.tenant ∧ t.root_gen = s'.kern.root_gen ∧
      check s.kern cap s.dom.tenant R_SNAPSHOT = true := by
  simp only [snapshot, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  by_cases hc : check s.kern cap s.dom.tenant R_SNAPSHOT = true
  · simp only [hc] at h; simp at h
    rcases e1 : run drain s with ⟨r1, s1⟩
    rw [e1] at h
    cases r1 with
    | error => simp at h
    | ok u1 =>
      obtain ⟨d1, -, -, d4, -, -, d7⟩ := drain_ok e1
      simp only [run_bind] at h
      rcases e2 : run (call .switchRoot) s1 with ⟨r2, s2⟩
      rw [e2] at h
      cases r2 with
      | error => simp at h
      | ok u2 =>
        have h2 := eff_call _ s1 u2 s2 e2
        subst h2
        simp [run_bind, run_get, run_modify, addC, run_ite] at h
        by_cases hr : s1.kern.root_gen + 1 < U64
        · simp [hr] at h; obtain ⟨rfl, rfl⟩ := h
          refine ⟨?_, by simp [d7], by have hr' := hr; rw [d7] at hr'; simp [d7]; omega, by simp [d4], rfl, hc⟩
          simp [d1, RustLink.snapshotCost, Cost.add_assoc, charge]
        · simp [hr] at h
  · simp [hc] at h

/-! ## Allocation failure -/

/-- With the allocator exhausted, `mmap(MAP_POPULATE)` of ≥ 1 page never succeeds
(the Rust `fresh_frame()?` propagates `ENOMEM`). -/
theorem call_fresh_fail {s : W} (hf : s.fail_alloc = true) :
    run (call .freshFrame) s = (.error ENOMEM, s) := by
  simp [call, run_bind, run_get, run_ite, hf]

theorem mmapPopulate_alloc_fail {n b : Nat} {s : W} (hf : s.fail_alloc = true) :
    ∀ a s', run (linuxRunM (.MmapPopulate (n + 1)) b) s ≠ (.ok a, s') := by
  intro a s' h
  simp only [linuxRunM, forN, run_bind] at h
  rcases e1 : run (forN n fun _ => do call .freshFrame; call .map4k) s with ⟨r1, s1⟩
  rw [e1] at h
  cases r1 with
  | error => simp at h
  | ok u =>
    have hs1 := eff_forN (fun _ => eff_bind (eff_call .freshFrame) (fun _ => eff_call .map4k)) n s u s1 e1
    have hf1 : s1.fail_alloc = true := by rw [hs1]; exact hf
    simp only [run_bind, call_fresh_fail hf1] at h
    simp at h

/-! ## The phase-1 hand mirrors are now theorems about the extracted code -/

/-- The phase-1 `linuxRun` program (used by `rk`) costs what extracted `linux_run` costs. -/
theorem linuxRunM_matches_mirror (op : LinuxOp) (b : Nat) :
    Eff (linuxRunM op b) (cost HalM (linuxRun op) ()) := by
  rw [RustLink.linux_run_exact]; exact linuxRunM_eff op b

/-- The phase-1 `restoreOk` guard is exactly what extracted `restore` requires. -/
theorem restore_matches_mirror {cap : SideCap} {tok : Tok} {s s' : W} {a : Unit}
    (h : run (restore cap tok) s = (.ok a, s')) :
    RustLink.restoreOk s.kern cap tok.owner s.dom.tenant = true := by
  obtain ⟨h1, h2⟩ := restore_owner_only h
  simp [RustLink.restoreOk, h1, h2]

/-- The phase-1 `unmapDeferredFlushes` count agrees with extracted `unmap_deferred`. -/
theorem unmapDeferred_matches_mirror {cap : SideCap} {sh : Bool} {n b : Nat} {s s' : W}
    (h : run (unmapDeferred cap sh n b) s = (.ok true, s')) :
    RustLink.unmapDeferredFlushes sh s.dom.unaware_threads = 0 := by
  obtain ⟨rfl, h2⟩ := unmapDeferred_defers_only_safe h
  simp [RustLink.unmapDeferredFlushes, h2, mayDefer]

/-! ## Thread census (extracted `add_thread` / `become_aware`) -/

/-- Safety invariant: while an unaware thread exists, no flush is pending. -/
def Inv (d : Dom) : Prop := 0 < d.unaware_threads → d.pending = 0 ∧ d.cross_pending = false

theorem addC_ok {bd x y r : Nat} {s s' : W} (h : run (addC bd x y) s = (.ok r, s')) :
    r = x + y ∧ x + y < bd ∧ s' = s := by
  unfold addC at h; split at h <;> simp at h; exact ⟨h.1.symm, by assumption, h.2.symm⟩

theorem subC_ok {x y r : Nat} {s s' : W} (h : run (subC x y) s = (.ok r, s')) :
    r = x - y ∧ y ≤ x ∧ s' = s := by
  unfold subC at h; split at h <;> simp at h; exact ⟨h.1.symm, by assumption, h.2.symm⟩

theorem drain_census {s s' : W} {a : Unit} (h : run drain s = (.ok a, s')) :
    s'.dom.aware_threads = s.dom.aware_threads := by
  simp only [drain, run_bind, run_get, run_modify, run_ite] at h
  split at h
  · rcases e2 : run (call .flush) s with ⟨r2, s2⟩
    rw [e2] at h; cases r2 <;> simp at h
    obtain ⟨-, rfl⟩ := h; rw [eff_call _ s _ s2 e2]
  · simp at h; obtain ⟨-, rfl⟩ := h; rfl

/-- `add_thread`: exactly one counter grows (without u32 overflow), the tenant is
kept, and `Inv` is preserved (an unaware thread drains first). -/
theorem addThread_ok {aw : Bool} {s s' : W} {a : Unit} (hi : Inv s.dom)
    (h : run (addThread aw) s = (.ok a, s')) :
    s'.dom.aware_threads + s'.dom.unaware_threads = s.dom.aware_threads + s.dom.unaware_threads + 1 ∧
      (if aw then s'.dom.aware_threads else s'.dom.unaware_threads) < U32 ∧
      s'.dom.tenant = s.dom.tenant ∧ Inv s'.dom := by
  cases aw
  · simp only [addThread, run_bind, run_get, run_modify, run_ite] at h
    simp at h
    rcases e1 : run drain s with ⟨r1, s1⟩
    rw [e1] at h
    cases r1 with
    | error => simp at h
    | ok u =>
      obtain ⟨-, p1, c1, t1, u1, -, -⟩ := drain_ok e1
      have hd1 := drain_census e1
      simp only [run_bind, run_get] at h
      rcases e3 : run (addC U32 s1.dom.unaware_threads 1) s1 with ⟨r3, s3⟩
      rw [e3] at h
      cases r3 with
      | error => simp at h
      | ok v =>
        obtain ⟨rfl, hb, rfl⟩ := addC_ok e3
        simp at h; obtain ⟨-, rfl⟩ := h
        exact ⟨by simp; omega, by simpa using hb, by simp [t1], fun _ => ⟨by simp [p1], by simp [c1]⟩⟩
  · simp only [addThread, run_bind, run_get, run_modify, run_ite] at h
    simp at h
    rcases e3 : run (addC U32 s.dom.aware_threads 1) s with ⟨r3, s3⟩
    rw [e3] at h
    cases r3 with
    | error => simp at h
    | ok v =>
      obtain ⟨rfl, hb, rfl⟩ := addC_ok e3
      simp at h; obtain ⟨-, rfl⟩ := h
      exact ⟨by simp; omega, by simpa using hb, rfl, fun hu => hi (by simpa using hu)⟩

/-- `become_aware`: the census total is unchanged and `Inv` is preserved. -/
theorem becomeAware_ok {s s' : W} {a : Unit} (hi : Inv s.dom)
    (h : run becomeAware s = (.ok a, s')) :
    s'.dom.aware_threads + s'.dom.unaware_threads = s.dom.aware_threads + s.dom.unaware_threads ∧
      s'.dom.tenant = s.dom.tenant ∧ s'.dom.unaware_threads ≤ s.dom.unaware_threads ∧ Inv s'.dom := by
  simp only [becomeAware, run_bind, run_get, run_modify, run_ite] at h
  by_cases hp : s.dom.unaware_threads > 0
  · simp only [hp] at h; simp at h
    rcases e1 : run (subC s.dom.unaware_threads 1) s with ⟨r1, s1⟩
    rw [e1] at h
    cases r1 with
    | error => simp at h
    | ok v =>
      obtain ⟨rfl, hb, rfl⟩ := subC_ok e1
      simp [run_bind, run_get] at h
      split at h
      · rename_i v2 s3 e3
        obtain ⟨rfl, -, rfl⟩ := addC_ok e3
        simp at h; obtain ⟨-, rfl⟩ := h
        refine ⟨by simp; omega, rfl, by simp, fun hu => ?_⟩
        have := hi hp; simpa using this
      · simp at h
  · simp [hp] at h; obtain ⟨-, rfl⟩ := h; exact ⟨rfl, rfl, Nat.le_refl _, hi⟩

/-! ## Totality: the ops succeed whenever the no-overflow bounds hold -/

theorem call_total {c : MCall} {s : W} (hc : c ≠ .freshFrame ∨ s.fail_alloc = false)
    (hf : costFits (s.spent + charge c) = true) :
    run (call c) s = (.ok (), { s with spent := s.spent + charge c }) := by
  unfold call
  cases c <;> simp_all [run_bind, run_get, run_set, run_ite]

theorem drain_total {s : W}
    (hf : costFits (s.spent + RustLink.drainCost s.dom.pending s.dom.cross_pending) = true) :
    ∃ s', run drain s = (.ok (), s') := by
  simp only [drain, run_bind, run_get, run_modify, run_ite]
  by_cases hc : (s.dom.pending != 0 || s.dom.cross_pending) = true
  · have hc' : ¬s.dom.pending = 0 ∨ s.dom.cross_pending = true := by simpa using hc
    have hf' : costFits (s.spent + charge .flush) = true := by
      simpa [RustLink.drainCost, hc', charge] using hf
    simp [hc, call_total (.inl (by intro h; cases h)) hf']
  · simp [hc]

/-- **Snapshot totality:** with the right, a non-overflowing `root_gen` and meter,
`snapshot` returns `Ok` (no panic, no errno). With `snapshot_ok`, its result is exact. -/
theorem snapshot_total {cap : SideCap} {s : W}
    (hc : check s.kern cap s.dom.tenant R_SNAPSHOT = true) (hr : s.kern.root_gen + 1 < U64)
    (hf : costFits (s.spent + RustLink.snapshotCost s.dom.pending s.dom.cross_pending) = true) :
    ∃ t s', run (snapshot cap) s = (.ok t, s') := by
  have fits_mono : ∀ a b : Cost Res, costFits (a + b) = true → costFits a = true := by
    intro a b h; simp [costFits, allRes] at h ⊢; omega
  obtain ⟨s1, e1⟩ := drain_total (fits_mono _ SNAPSHOT_ROOT (by
    simpa [RustLink.snapshotCost, Cost.add_assoc] using hf))
  obtain ⟨d1, -, -, d4, -, -, d7⟩ := drain_ok e1
  have hf2 : costFits (s1.spent + charge .switchRoot) = true := by
    rw [d1]; simpa [RustLink.snapshotCost, Cost.add_assoc, charge] using hf
  simp only [snapshot, checkM, run_bind, run_get, run_throw, run_pure, run_ite, hc]
  simp [run_bind, run_get, e1]
  rw [call_total (.inl (by intro h; cases h)) hf2]
  have hr' : s1.kern.root_gen + 1 < U64 := by rw [d7]; exact hr
  simp [addC, hr']

/-! ## `rk` parameters are the costs of the extracted ops -/

theorem chargeMap_cost {n : Nat} {s s' : W} {a : Unit}
    (h : run (do budgetCharge n; forN n fun _ => call .map4k) s = (.ok a, s')) :
    s'.spent = s.spent + scale MAP_4K n := by
  rw [run_bind] at h
  rcases e1 : run (budgetCharge n) s with ⟨r1, s1⟩
  rw [e1] at h
  cases r1 with
  | error => simp at h
  | ok u =>
    have hs : s1.spent = s.spent := by
      simp only [budgetCharge, run_bind, run_get, run_set, run_throw, run_ite] at e1
      split at e1 <;> simp at e1; obtain ⟨-, rfl⟩ := e1; rfl
    rw [eff_forN (fun _ => eff_call .map4k) n s1 _ s' h]; simp [hs, charge]

/-- Extracted `cas_map` of `n` frames costs exactly `n · MAP_4K`: zero-copy, no
alloc; for one page this is `rk.cShare`. -/
theorem casMap_cost {cap : SideCap} {vis : Vis} {n b : Nat} {s s' : W} {a : Unit}
    (h : run (casMap cap vis n b) s = (.ok a, s')) : s'.spent = s.spent + scale MAP_4K n := by
  obtain ⟨hc, ht, hv⟩ := casMap_acl h
  simp only [casMap, checkM, run_bind, run_get, run_throw, run_pure, run_ite] at h
  rcases hv with rfl | rfl <;> simp [hc, ht, run_bind, run_get, run_ite] at h <;>
    exact chargeMap_cost (by rw [run_bind]; exact h)

theorem rk_cShare_extracted {cap : SideCap} {vis : Vis} {b : Nat} {s s' : W} {a : Unit}
    (h : run (casMap cap vis 1 b) s = (.ok a, s')) : s'.spent = s.spent + RustLink.rk.cShare := by
  rw [casMap_cost h]; congr 1; apply Cost.ext; funext x; simp [scale, RustLink.rk]

/-- Extracted `snapshot` costs at most `rk.cSnap`. -/
theorem rk_cSnap_extracted {cap : SideCap} {s s' : W} {t : Tok} (h : run (snapshot cap) s = (.ok t, s')) :
    ∃ c, c ≤ RustLink.rk.cSnap ∧ s'.spent = s.spent + c :=
  ⟨_, RustLink.snapshotCost_le _ _, (snapshot_ok h).1⟩

/-! ## Release build (u64 wrapping) -/

/-- Wrapping `+` of the release profile. -/
def addW (bound a b : Nat) : Nat := (a + b) % bound

/-- Every `Ok` result of the checked `+` equals the release (wrapping) result, so
each `Ok`-run theorem above also describes the release build on the same input;
`*_total` gives the inputs on which the checked build is `Ok`. -/
theorem addC_eq_release {bd x y r : Nat} {s s' : W} (h : run (addC bd x y) s = (.ok r, s')) :
    r = addW bd x y := by
  obtain ⟨rfl, hb, -⟩ := addC_ok h; simp [addW, Nat.mod_eq_of_lt hb]

/-! ### (d) M → Prog embedding: `rk.lcode` is the extracted op

`linuxRunP` is generated from the same Rust `linux_run` body as `linuxRunM`
(the extractor's fail-closed `embed`). It is the phase-1 Linux tier *by
definition*, and its `Prog` cost is exactly what the monadic op charges. -/

theorem rk_lcode_extracted : RustLink.rk.lcode = linuxRunP := by
  funext op; cases op <;> rfl

theorem linuxRunM_embed (op : LinuxOp) (b : Nat) :
    Eff (linuxRunM op b) (cost HalM (linuxRunP op) ()) := by
  rw [← rk_lcode_extracted]; exact linuxRunM_matches_mirror op b

end FormLang.RustLink2
