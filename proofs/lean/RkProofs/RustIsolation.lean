import RkProofs.RustAddrSpace

/-!
# (i) Composed tenant isolation / noninterference over the Rust-pinned facts

One abstract kernel machine whose state is the product of the per-module
states that the Rust kernel proves things about, and whose tenant syscalls
are guarded exactly by those (pinned) facts:

| component | Rust fact (pinned in `RustGen.isolationFacts` / `verusFacts`) |
|---|---|
| `mem : AS` (page tables + frames) | `RustAddrSpace.Step` (frame_spec FA-1..4, `lemma_cross_root`, `soft_bits_admitted`), invariant `Inv` |
| frame reuse after unmap | `frame_spec::quiescent` + `lemma_tlb_ack`, `tlb_ack::lemma_trace_acked_implies_flushed`, `pcid_reuse::lemma_loaded_entries_current` (hardware refinement H2) |
| `used` (memory.max) | `quota_step::charge_spec` / `charge_step` / `uncharge_step` / `lemma_history` |
| `fs` (backing store) | `mount_path::under_spec`, `lemma_resolve_contained`, `is_under_bytes`, `is_normalized_bytes` |
| `rng` (per-tenant CSPRNG) | `rng_core::reseed_mix`, `lemma_mix_injective`, `lemma_never_converge` |
| `alive`/`mail` (pids, signals) | `sigmail::prove_take_only_own_mail` (Kani) + pid namespace partition (C3) |
| `dma` (IOMMU ledger) | `dma_ledger::owns`, `grant`, `revoke`, `lemma_exclusive` |
| SMT / kernel mappings | `coresched::inv`, `lemma_no_two_tenants`, `lemma_every_execution`, `core_claim`; `kpti_plan::in_span`, `stack_top_page` (hardware refinement H3, H4) |
| idle | `idle_timer::idle_timer_plan` (availability only; not used for NI) |

Main results (0 sorry, standard axioms only, checked by
`scripts/verify-lean-link.sh` in rust-kernel):

* `good_step`: the composed invariant `Good` (address-space separation `Inv`,
  CAS frames shared, DMA grants only on the grantee tenant's private frames)
  holds in every reachable state, and every memory transition is a
  `RustAddrSpace.Step` (so `sep` / `frameOwner_eq` apply).
* `respect` (integrity): a syscall of tenant `u` leaves tenant `v`'s view
  (its memory as seen through its own page tables, contents and DMA state,
  its files, its pids and their mail, its quota usage and CSPRNG) unchanged.
* `consistent` (confidentiality): the result and the post-view of `u`'s
  syscall depend only on `u`'s pre-view (plus the public CAS layer).
* `noninterference`: for every trace, `u`'s outputs and final view are the same
  as in the trace with every other tenant's syscalls removed.
* `dma_isolated`, `files_isolated`, `pids_isolated`, `memory_isolated`: the
  per-resource corollaries the task statement asks for.

Explicit assumptions (the only hypotheses of `noninterference`):

* **A1 allocator** (`IsoCfg.fresh_ok`): the frame allocator returns a non-live
  frame (`frame_spec::lemma_alloc`) and never fails for an in-quota request.
  The second half is a capacity assumption: sum of tenant `memory.max` + CAS
  fits physical memory. Without it ENOMEM is a resource channel.
* **C2 roots** (`RootsDisjoint`): no path is under two tenants' roots
  (configuration of per-tenant mount sources).
* **C3 pid namespaces** (`IsoCfg.pidT`): pids are partitioned per tenant and a
  tenant names only its own (the Rust kernel's global `NEXT_PID` is hidden by
  `resolve_vpid` only inside a pid namespace; outside, pid numbers are a known
  allocation-rate channel, see LEAN-RUST-LINK.md).

Hardware refinement assumptions (justify that the abstract `load`/`store`/DMA
semantics is what the CPU and IOMMU do; not Lean hypotheses, listed in
docs/LEAN-RUST-LINK.md "Assumptions"):

* **H1 MMU**: x86-64 4-level walk semantics as modelled by `pt_core` (`view`).
* **H2 TLB**: INVLPG/INVPCID/CR3 writes flush as documented, and an IPI ack is
  sent after the responder's flush (with `tlb_ack`, `pcid_reuse`, `quiescent`:
  a freed frame is unreachable through any TLB).
* **H3 SMT**: microarchitectural state is only shared between SMT siblings,
  and the IBPB/VERW barriers clear it (with `coresched`: siblings run one
  tenant).
* **H4 KPTI**: user CR3 maps only the `kpti_plan` spans (Meltdown-class reads
  limited to them).
* **H5 IOMMU**: DMA is translated by the programmed tables, which equal the
  ledger (`iommu_spec::lemma_dma_only_granted`).
* **H6 entropy**: `reseed` entropy is an input to the reseeding tenant only.

Not covered (honest): timing/cache channels beyond H3, the shared CAS layer is
public by design (read-only, `soft_bits_admitted`), `FLAG_SHM` writable shared
frames are treated as private to their tenant (not modelled), cgroup cpu
accounting, and the mirrors of the Rust ops below are reviewed, not extracted.
-/

namespace FormLang.RustIsolation
open FormLang FormLang.RustGen FormLang.RustAddrSpace

/-- `mount_path::under_spec` on byte lists (`0x2f` = `/`). -/
def underP (path pre : List Nat) : Bool :=
  if pre = [0x2f] then path.head? == some 0x2f
  else pre.isPrefixOf path && (path.length == pre.length || path[pre.length]? == some 0x2f)

/-- Fixed configuration (and the allocator oracle). -/
structure IsoCfg where
  root : Nat → List Nat
  qmax : Nat → Nat
  pidT : Nat → Nat
  domT : Nat → Nat
  fresh : AS → Nat
  /-- A1: the allocator returns a frame that is not live (`lemma_alloc`). -/
  fresh_ok : ∀ m : AS, m.live (fresh m) = false
  mixR : Nat → Nat → Nat
  stepR : Nat → Nat

/-- C2: tenant roots are disjoint subtrees. -/
def RootsDisjoint (c : IsoCfg) : Prop :=
  ∀ u v p, u ≠ v → underP p (c.root u) = true → underP p (c.root v) = true → False

structure Sys where
  mem : AS
  cont : Nat → Nat
  cas : Nat → Option Nat
  fs : List Nat → Option Nat
  alive : Nat → Bool
  mail : Nat → Nat
  dma : Nat → Option Nat
  used : Nat → Nat
  rng : Nat → Nat

def EFAULT := 14
def EEXIST := 17
def EINVAL := 22
def EBUSY := 16
def EDQUOT := 122
def EACCES := 13
def ESRCH := 3
def ENOENT := 2
def EAGAIN := 11

abbrev Out := Except Nat Nat

inductive TOp
  | mmap (va : Nat) | munmap (va : Nat) | load (va : Nat) | store (va x : Nat)
  | mapCas (va h : Nat)
  | fsRead (p : List Nat) | fsWrite (p : List Nat) (x : Nat)
  | spawn (pid : Nat) | kill (pid bit : Nat) | takeMail (pid : Nat)
  | dmaGrant (d va : Nat) | dmaRevoke (d va : Nat) | dmaWrite (d va x : Nat)
  | getrandom | reseed (e : Nat)

inductive Op
  | t (u : Nat) (o : TOp)
  /-- CAS publication of blob `h` (public layer, observed by all). -/
  | publish (h x : Nat)

section
variable (c : IsoCfg)

def upd {α} (f : Nat → α) (k : Nat) (x : α) : Nat → α := fun g => if g = k then x else f g

def mapAt (m : AS) (u va : Nat) (e : Option (Nat × Bool)) : Nat → Nat → Option (Nat × Bool) :=
  fun v w => if v = u ∧ w = va then e else m.map v w

/-- The tenant syscalls (mirrors of the Rust ops, guarded by the pinned facts). -/
def tstep (u : Nat) : TOp → Sys → Sys × Out
  | .mmap va, s =>
    match s.mem.map u va with
    | some _ => (s, .error EEXIST)
    | none =>
      if s.used u + 1 ≤ c.qmax u then   -- quota_step::charge_spec
        let f := c.fresh s.mem
        ({ s with mem := { s.mem with live := fun g => g == f || s.mem.live g,
                                      map := mapAt s.mem u va (some (f, false)) },
                  cont := upd s.cont f 0,          -- frame_scrub: fresh frames are zero
                  used := upd s.used u (s.used u + 1) }, .ok 0)
      else (s, .error EDQUOT)
  | .munmap va, s =>
    match s.mem.map u va with
    | none => (s, .error EINVAL)
    | some (_, true) => ({ s with mem := { s.mem with map := mapAt s.mem u va none } }, .ok 0)
    | some (f, false) =>
      match s.dma f with
      | some _ => (s, .error EBUSY)     -- quiescent: no DMA pin
      | none => ({ s with mem := { s.mem with map := mapAt s.mem u va none,
                                              live := fun g => g != f && s.mem.live g },
                          used := upd s.used u (s.used u - 1) }, .ok 0)
  | .load va, s =>
    match s.mem.map u va with
    | some (f, _) => (s, .ok (s.cont f))
    | none => (s, .error EFAULT)
  | .store va x, s =>
    match s.mem.map u va with
    | some (f, false) => ({ s with cont := upd s.cont f x }, .ok 0)
    | _ => (s, .error EFAULT)           -- shared CAS leaves are read-only
  | .mapCas va h, s =>
    match s.cas h, s.mem.map u va with
    | some f, none => ({ s with mem := { s.mem with map := mapAt s.mem u va (some (f, true)) } }, .ok 0)
    | none, _ => (s, .error ENOENT)
    | some _, some _ => (s, .error EEXIST)
  | .fsRead p, s =>
    if underP p (c.root u) then
      match s.fs p with
      | some x => (s, .ok x)
      | none => (s, .error ENOENT)
    else (s, .error EACCES)
  | .fsWrite p x, s =>
    if underP p (c.root u) then ({ s with fs := fun q => if q = p then some x else s.fs q }, .ok 0)
    else (s, .error EACCES)
  | .spawn pid, s =>
    if c.pidT pid = u ∧ s.alive pid = false then
      ({ s with alive := upd s.alive pid true, mail := upd s.mail pid 0 }, .ok pid)
    else (s, .error EAGAIN)
  | .kill pid bit, s =>
    if c.pidT pid = u ∧ s.alive pid = true then
      ({ s with mail := upd s.mail pid (s.mail pid ||| bit) }, .ok 0)
    else (s, .error ESRCH)
  | .takeMail pid, s =>
    if c.pidT pid = u then ({ s with mail := upd s.mail pid 0 }, .ok (s.mail pid))
    else (s, .error ESRCH)
  | .dmaGrant d va, s =>
    if c.domT d = u then
      match s.mem.map u va with
      | some (f, false) =>
        match s.dma f with
        | none => ({ s with dma := upd s.dma f (some d) }, .ok 0)
        | some d' => if d' = d then (s, .ok 0) else (s, .error EBUSY)
      | _ => (s, .error EFAULT)
    else (s, .error EACCES)
  | .dmaRevoke d va, s =>
    if c.domT d = u then
      match s.mem.map u va with
      | some (f, false) =>
        if s.dma f = some d then ({ s with dma := upd s.dma f none }, .ok 1) else (s, .ok 0)
      | _ => (s, .ok 0)
    else (s, .error EACCES)
  | .dmaWrite d va x, s =>
    if c.domT d = u then
      match s.mem.map u va with
      | some (f, false) =>
        if s.dma f = some d then ({ s with cont := upd s.cont f x }, .ok 0) else (s, .error EFAULT)
      | _ => (s, .error EFAULT)
    else (s, .error EFAULT)
  | .getrandom, s => ({ s with rng := upd s.rng u (c.stepR (s.rng u)) }, .ok (s.rng u))
  | .reseed e, s => ({ s with rng := upd s.rng u (c.mixR (s.rng u) e) }, .ok 0)

def step : Op → Sys → Sys × Out
  | .t u o, s => tstep c u o s
  | .publish h x, s =>
    match s.cas h with
    | some _ => (s, .error EEXIST)
    | none =>
      let f := c.fresh s.mem
      ({ s with mem := { s.mem with live := fun g => g == f || s.mem.live g,
                                    shared := fun g => g == f || s.mem.shared g },
                cont := upd s.cont f x, cas := upd s.cas h (some f) }, .ok 0)

/-- Composed invariant. -/
def Good (s : Sys) : Prop :=
  Reach s.mem ∧
  (∀ h f, s.cas h = some f → s.mem.shared f = true) ∧
  (∀ f d, s.dma f = some d → ∃ va, s.mem.map (c.domT d) va = some (f, false))

/-- What tenant `u` can observe. Frame identities are not observable. -/
structure View where
  mem : Nat → Option (Bool × Nat × Option Nat)
  pub : Nat → Option Nat
  fs : List Nat → Option Nat
  pids : Nat → Option (Bool × Nat)
  used : Nat
  rng : Nat

def view (u : Nat) (s : Sys) : View where
  mem := fun va => (s.mem.map u va).map fun p => (p.2, s.cont p.1, s.dma p.1)
  pub := fun h => (s.cas h).map s.cont
  fs := fun p => if underP p (c.root u) then s.fs p else none
  pids := fun pid => if c.pidT pid = u then some (s.alive pid, s.mail pid) else none
  used := s.used u
  rng := s.rng u

def init0 : Sys := ⟨RustAddrSpace.init, fun _ => 0, fun _ => none, fun _ => none,
  fun _ => false, fun _ => 0, fun _ => none, fun _ => 0, fun _ => 0⟩

theorem good_init : Good c init0 := by
  refine ⟨Reach.init, ?_, ?_⟩ <;> intros <;> simp_all [init0]

theorem mapped_live {s : Sys} (g : Good c s) {v w f b} (h : s.mem.map v w = some (f, b)) :
    s.mem.live f = true := (reach_inv g.1).1 _ _ _ _ h

theorem priv_unique {s : Sys} (g : Good c s) {u va v w f b}
    (h1 : s.mem.map u va = some (f, false)) (h2 : s.mem.map v w = some (f, b)) :
    v = u ∧ w = va ∧ b = false := by
  obtain ⟨_, hb, _, hu⟩ := reach_inv g.1
  have e1 := hb _ _ _ _ h1; have e2 := hb _ _ _ _ h2
  have : b = false := by rw [e2, ← e1]
  subst this
  obtain ⟨a, b⟩ := hu _ _ _ _ _ h2 h1
  exact ⟨a, b, rfl⟩

theorem priv_not_shared {s : Sys} (g : Good c s) {u va f}
    (h1 : s.mem.map u va = some (f, false)) : s.mem.shared f = false :=
  ((reach_inv g.1).2.1 _ _ _ _ h1).symm

/-- Every memory transition of the composed machine is a sequence of
Rust-admitted `RustAddrSpace.Step`s, and the composed invariant is kept. -/
theorem good_step {s : Sys} (g : Good c s) (o : Op) : Good c (step c o s).1 := by
  obtain ⟨hr, hcas, hdma⟩ := g
  cases o with
  | publish h x =>
    simp only [step]; split
    · exact ⟨hr, hcas, hdma⟩
    · next hn =>
      have hfl := c.fresh_ok s.mem
      have hm0 : ∀ v w b, s.mem.map v w ≠ some (c.fresh s.mem, b) := by
        intro v w b hm; have := (reach_inv hr).1 _ _ _ _ hm; simp [hfl] at this
      have hs0 : s.mem.shared (c.fresh s.mem) = false := by
        cases e : s.mem.shared (c.fresh s.mem)
        · rfl
        · have := (reach_inv hr).2.2.1 _ e; simp [hfl] at this
      refine ⟨Reach.step hr (Step.newShared _ _ hm0 hs0), ?_, ?_⟩
      · intro h' f hf; simp only [upd] at hf; dsimp only
        split at hf
        · cases hf; simp
        · simp [hcas _ _ hf]
      · intro f d hf; exact hdma f d hf
  | t u o =>
    cases o with
    | mmap va =>
      simp only [step, tstep]; split
      · exact ⟨hr, hcas, hdma⟩
      · next hv =>
        split
        · refine ⟨Reach.step hr (Step.mapPriv _ u va _ (c.fresh_ok _) hv), ?_, ?_⟩
          · intro h f hf; simp [hcas _ _ hf]
          · intro f d hf
            obtain ⟨w, hw⟩ := hdma f d hf
            have hne : ¬ (c.domT d = u ∧ w = va) := by
              rintro ⟨rfl, rfl⟩; simp [hv] at hw
            exact ⟨w, by simp [mapAt, hne, hw]⟩
        · exact ⟨hr, hcas, hdma⟩
    | munmap va =>
      simp only [step, tstep]; split
      · exact ⟨hr, hcas, hdma⟩
      · next f hm =>
        refine ⟨Reach.step hr (Step.unmap _ u va), hcas, ?_⟩
        intro f' d hf
        obtain ⟨w, hw⟩ := hdma f' d hf
        have hne : ¬ (c.domT d = u ∧ w = va) := by
          rintro ⟨rfl, rfl⟩; rw [hm] at hw; cases hw
        exact ⟨w, by simp [mapAt, hne, hw]⟩
      · next f hm =>
        split
        · exact ⟨hr, hcas, hdma⟩
        · next hd =>
          have g0 : Good c s := ⟨hr, hcas, hdma⟩
          have r1 := Reach.step hr (Step.unmap _ u va)
          have hq : ∀ v w b, mapAt s.mem u va none v w ≠ some (f, b) := by
            intro v w b h
            simp only [mapAt] at h; split at h
            · cases h
            · next hne => obtain ⟨a, b, _⟩ := priv_unique c g0 hm h; exact hne ⟨a, b⟩
          refine ⟨Reach.step r1 (Step.free _ f hq (priv_not_shared c g0 hm)), hcas, ?_⟩
          intro f' d hf
          obtain ⟨w, hw⟩ := hdma f' d hf
          have hne : ¬ (c.domT d = u ∧ w = va) := by
            rintro ⟨rfl, rfl⟩; rw [hm] at hw; cases hw; rw [hd] at hf; cases hf
          exact ⟨w, by simp [mapAt, hne, hw]⟩
    | mapCas va h =>
      simp only [step, tstep]; split
      · next f hc hv =>
        refine ⟨Reach.step hr (Step.mapShared _ u va f (hcas _ _ hc) hv), hcas, ?_⟩
        intro f' d hf
        obtain ⟨w, hw⟩ := hdma f' d hf
        have hne : ¬ (c.domT d = u ∧ w = va) := by
          rintro ⟨rfl, rfl⟩; rw [hv] at hw; cases hw
        exact ⟨w, by simp [mapAt, hne, hw]⟩
      all_goals exact ⟨hr, hcas, hdma⟩
    | dmaGrant d va =>
      simp only [step, tstep]
      split
      · next hu =>
        split
        · next f hm =>
          split
          · next hd =>
            refine ⟨hr, hcas, ?_⟩
            intro f' d' hf; simp only [upd] at hf; split at hf
            · next e => cases hf; subst e; exact ⟨va, by rw [hu]; exact hm⟩
            · exact hdma f' d' hf
          · split <;> exact ⟨hr, hcas, hdma⟩
        · exact ⟨hr, hcas, hdma⟩
      · exact ⟨hr, hcas, hdma⟩
    | dmaRevoke d va =>
      simp only [step, tstep]
      split
      · split
        · split
          · refine ⟨hr, hcas, ?_⟩
            intro f' d' hf; simp only [upd] at hf; split at hf
            · cases hf
            · exact hdma f' d' hf
          · exact ⟨hr, hcas, hdma⟩
        · exact ⟨hr, hcas, hdma⟩
      · exact ⟨hr, hcas, hdma⟩
    | load va => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | store va x => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | dmaWrite d va x =>
      simp only [step, tstep]; split
      · split
        · split <;> exact ⟨hr, hcas, hdma⟩
        · exact ⟨hr, hcas, hdma⟩
      · exact ⟨hr, hcas, hdma⟩
    | fsRead p => simp only [step, tstep]; split <;> (try split) <;> exact ⟨hr, hcas, hdma⟩
    | fsWrite p x => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | spawn pid => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | kill pid bit => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | takeMail pid => simp only [step, tstep]; split <;> exact ⟨hr, hcas, hdma⟩
    | getrandom => exact ⟨hr, hcas, hdma⟩
    | reseed e => exact ⟨hr, hcas, hdma⟩

theorem view_eq_of {v : Nat} {s t : Sys}
    (hmap : ∀ w, t.mem.map v w = s.mem.map v w)
    (hcd : ∀ w g b, s.mem.map v w = some (g, b) → t.cont g = s.cont g ∧ t.dma g = s.dma g)
    (hcas : t.cas = s.cas) (hpc : ∀ h g, s.cas h = some g → t.cont g = s.cont g)
    (hfs : ∀ p, underP p (c.root v) = true → t.fs p = s.fs p)
    (hpid : ∀ pid, c.pidT pid = v → t.alive pid = s.alive pid ∧ t.mail pid = s.mail pid)
    (hu : t.used v = s.used v) (hrng : t.rng v = s.rng v) : view c v t = view c v s := by
  simp only [view, View.mk.injEq]
  refine ⟨funext fun w => ?_, funext fun h => ?_, funext fun p => ?_, funext fun pid => ?_, hu, hrng⟩
  · rw [hmap w]; cases e : s.mem.map v w with
    | none => rfl
    | some q => obtain ⟨g, b⟩ := q; obtain ⟨h1, h2⟩ := hcd w g b e; simp [h1, h2]
  · rw [hcas]; cases e : s.cas h with
    | none => rfl
    | some g => simp [hpc h g e]
  · split
    · next hp => exact hfs p hp
    · rfl
  · split
    · next hp => obtain ⟨h1, h2⟩ := hpid pid hp; simp [h1, h2]
    · rfl

/-- A frame privately mapped by `u` is invisible to every other tenant `v`
(not mapped by `v`, not a CAS frame). -/
theorem priv_invisible {s : Sys} (g : Good c s) {u va f v} (hm : s.mem.map u va = some (f, false))
    (huv : u ≠ v) :
    (∀ w g' b, s.mem.map v w = some (g', b) → g' ≠ f) ∧ (∀ h g', s.cas h = some g' → g' ≠ f) := by
  refine ⟨?_, ?_⟩
  · rintro w g' b h rfl; exact huv (priv_unique c g hm h).1.symm
  · rintro h g' hc rfl; have := g.2.1 _ _ hc; rw [priv_not_shared c g hm] at this; cases this

/-- A non-live frame is invisible to everyone. -/
theorem dead_invisible {s : Sys} (g : Good c s) {f} (hf : s.mem.live f = false) {v} :
    (∀ w g' b, s.mem.map v w = some (g', b) → g' ≠ f) ∧ (∀ h g', s.cas h = some g' → g' ≠ f) := by
  refine ⟨?_, ?_⟩
  · rintro w g' b h rfl; rw [mapped_live c g h] at hf; cases hf
  · rintro h g' hc rfl
    have := (reach_inv g.1).2.2.1 _ (g.2.1 _ _ hc); rw [this] at hf; cases hf

/-- **Integrity (local respect)**: a syscall of tenant `u` does not change any
other tenant's view: its memory (through its own page tables), the contents and
DMA state of its frames, its files, its pids and mail, its quota and CSPRNG. -/
theorem respect (hroots : RootsDisjoint c) {s : Sys} (g : Good c s) {u v : Nat} (huv : u ≠ v)
    (o : TOp) : view c v (tstep c u o s).1 = view c v s := by
  have hvu : v ≠ u := fun h => huv h.symm
  have hmA : ∀ (m : AS) va e w, mapAt m u va e v w = m.map v w := by intros; simp [mapAt, hvu]
  have hU : ∀ {α} (f : Nat → α) x, upd f u x v = f v := by intros; simp [upd, hvu]
  have keep := fun t (h1 : ∀ w, t.mem.map v w = s.mem.map v w) (h2 : t.cont = s.cont)
      (h3 : t.dma = s.dma) (h4 : t.cas = s.cas) (h5 : t.fs = s.fs) (h6 : t.alive = s.alive)
      (h7 : t.mail = s.mail) (h8 : t.used v = s.used v) (h9 : t.rng v = s.rng v) =>
    view_eq_of c (t := t) h1 (by intros; simp [h2, h3]) h4 (by intros; simp [h2])
      (by intros; simp [h5]) (by intros; simp [h6, h7]) h8 h9
  have cupd := fun f (i : (∀ w g' b, s.mem.map v w = some (g', b) → g' ≠ f) ∧
      (∀ h g', s.cas h = some g' → g' ≠ f)) x =>
    view_eq_of c (v := v) (s := s) (t := { s with cont := upd s.cont f x }) (fun _ => rfl)
      (fun w g' b h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩) rfl
      (fun h g' hc => by simp [upd, i.2 _ _ hc]) (fun _ _ => rfl) (fun _ _ => ⟨rfl, rfl⟩) rfl rfl
  have pidne : ∀ {pid p'}, c.pidT pid = u → c.pidT p' = v → p' ≠ pid := by
    rintro pid p' h1 h2 rfl; exact huv (h1.symm.trans h2)
  cases o with
  | mmap va =>
    simp only [tstep]; split
    · rfl
    · split
      · have i := dead_invisible c g (c.fresh_ok s.mem) (v := v)
        exact view_eq_of c (hmA _ _ _) (fun w g' b h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩)
          rfl (fun h g' hc => by simp [upd, i.2 _ _ hc]) (fun _ _ => rfl) (fun _ _ => ⟨rfl, rfl⟩)
          (hU _ _) rfl
      · rfl
  | munmap va =>
    simp only [tstep]; split
    · rfl
    · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl rfl rfl rfl
    · split
      · rfl
      · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl rfl (hU _ _) rfl
  | load va => simp only [tstep]; split <;> rfl
  | store va x =>
    simp only [tstep]; split
    · next f hm => exact cupd f (priv_invisible c g hm huv) x
    · rfl
  | mapCas va h =>
    simp only [tstep]; split
    · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl rfl rfl rfl
    all_goals rfl
  | fsRead p => simp only [tstep]; split <;> (try split) <;> rfl
  | fsWrite p x =>
    simp only [tstep]; split
    · next hp =>
      exact view_eq_of c (fun _ => rfl) (fun _ _ _ _ => ⟨rfl, rfl⟩) rfl (fun _ _ _ => rfl)
        (fun q hq => by
          have : q ≠ p := by rintro rfl; exact hroots u v q huv hp hq
          simp [this]) (fun _ _ => ⟨rfl, rfl⟩) rfl rfl
    · rfl
  | spawn pid =>
    simp only [tstep]; split
    · next hp =>
      exact view_eq_of c (fun _ => rfl) (fun _ _ _ _ => ⟨rfl, rfl⟩) rfl (fun _ _ _ => rfl)
        (fun _ _ => rfl) (fun p' hp' => by simp [upd, pidne hp.1 hp']) rfl rfl
    · rfl
  | kill pid bit =>
    simp only [tstep]; split
    · next hp =>
      exact view_eq_of c (fun _ => rfl) (fun _ _ _ _ => ⟨rfl, rfl⟩) rfl (fun _ _ _ => rfl)
        (fun _ _ => rfl) (fun p' hp' => by simp [upd, pidne hp.1 hp']) rfl rfl
    · rfl
  | takeMail pid =>
    simp only [tstep]; split
    · next hp =>
      exact view_eq_of c (fun _ => rfl) (fun _ _ _ _ => ⟨rfl, rfl⟩) rfl (fun _ _ _ => rfl)
        (fun _ _ => rfl) (fun p' hp' => by simp [upd, pidne hp hp']) rfl rfl
    · rfl
  | dmaGrant d va =>
    simp only [tstep]; split
    · split
      · next f hm =>
        have i := priv_invisible c g hm huv
        split
        · exact view_eq_of c (fun _ => rfl) (fun w g' b h => ⟨rfl, by simp [upd, i.1 _ _ _ h]⟩)
            rfl (fun _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ => ⟨rfl, rfl⟩) rfl rfl
        · split <;> rfl
      · rfl
    · rfl
  | dmaRevoke d va =>
    simp only [tstep]; split
    · split
      · next f hm =>
        have i := priv_invisible c g hm huv
        split
        · exact view_eq_of c (fun _ => rfl) (fun w g' b h => ⟨rfl, by simp [upd, i.1 _ _ _ h]⟩)
            rfl (fun _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ => ⟨rfl, rfl⟩) rfl rfl
        · rfl
      · rfl
    · rfl
  | dmaWrite d va x =>
    simp only [tstep]; split
    · split
      · next f hm =>
        split
        · exact cupd f (priv_invisible c g hm huv) x
        · rfl
      · rfl
    · rfl
  | getrandom => exact keep _ (fun _ => rfl) rfl rfl rfl rfl rfl rfl rfl (hU _ _)
  | reseed e => exact keep _ (fun _ => rfl) rfl rfl rfl rfl rfl rfl rfl (hU _ _)

/-- What tenant `u` experiences: a private machine over its own view. The
composed kernel refines this per tenant (`tstep_view`), so `u`'s results and
next view are a function of its current view only. -/
def vstep (u : Nat) : TOp → View → View × Out
  | .mmap va, V =>
    match V.mem va with
    | some _ => (V, .error EEXIST)
    | none => if V.used + 1 ≤ c.qmax u then
        ({ V with mem := upd V.mem va (some (false, 0, none)), used := V.used + 1 }, .ok 0)
      else (V, .error EDQUOT)
  | .munmap va, V =>
    match V.mem va with
    | none => (V, .error EINVAL)
    | some (true, _, _) => ({ V with mem := upd V.mem va none }, .ok 0)
    | some (false, _, some _) => (V, .error EBUSY)
    | some (false, _, none) => ({ V with mem := upd V.mem va none, used := V.used - 1 }, .ok 0)
  | .load va, V =>
    match V.mem va with
    | some (_, x, _) => (V, .ok x)
    | none => (V, .error EFAULT)
  | .store va x, V =>
    match V.mem va with
    | some (false, _, d) => ({ V with mem := upd V.mem va (some (false, x, d)) }, .ok 0)
    | _ => (V, .error EFAULT)
  | .mapCas va h, V =>
    match V.pub h, V.mem va with
    | some x, none => ({ V with mem := upd V.mem va (some (true, x, none)) }, .ok 0)
    | none, _ => (V, .error ENOENT)
    | some _, some _ => (V, .error EEXIST)
  | .fsRead p, V =>
    if underP p (c.root u) then
      match V.fs p with
      | some x => (V, .ok x)
      | none => (V, .error ENOENT)
    else (V, .error EACCES)
  | .fsWrite p x, V =>
    if underP p (c.root u) then ({ V with fs := fun q => if q = p then some x else V.fs q }, .ok 0)
    else (V, .error EACCES)
  | .spawn pid, V =>
    match V.pids pid with
    | some (false, _) => ({ V with pids := upd V.pids pid (some (true, 0)) }, .ok pid)
    | _ => (V, .error EAGAIN)
  | .kill pid bit, V =>
    match V.pids pid with
    | some (true, m) => ({ V with pids := upd V.pids pid (some (true, m ||| bit)) }, .ok 0)
    | _ => (V, .error ESRCH)
  | .takeMail pid, V =>
    match V.pids pid with
    | some (a, m) => ({ V with pids := upd V.pids pid (some (a, 0)) }, .ok m)
    | none => (V, .error ESRCH)
  | .dmaGrant d va, V =>
    if c.domT d = u then
      match V.mem va with
      | some (false, x, none) => ({ V with mem := upd V.mem va (some (false, x, some d)) }, .ok 0)
      | some (false, _, some d') => if d' = d then (V, .ok 0) else (V, .error EBUSY)
      | _ => (V, .error EFAULT)
    else (V, .error EACCES)
  | .dmaRevoke d va, V =>
    if c.domT d = u then
      match V.mem va with
      | some (false, x, some d') =>
        if some d' = some d then ({ V with mem := upd V.mem va (some (false, x, none)) }, .ok 1)
        else (V, .ok 0)
      | _ => (V, .ok 0)
    else (V, .error EACCES)
  | .dmaWrite d va x, V =>
    if c.domT d = u then
      match V.mem va with
      | some (false, _, some d') =>
        if some d' = some d then ({ V with mem := upd V.mem va (some (false, x, some d')) }, .ok 0)
        else (V, .error EFAULT)
      | _ => (V, .error EFAULT)
    else (V, .error EFAULT)
  | .getrandom, V => ({ V with rng := c.stepR V.rng }, .ok V.rng)
  | .reseed e, V => ({ V with rng := c.mixR V.rng e }, .ok 0)

/-- Publication as seen by any tenant. -/
def vpublish (h x : Nat) (V : View) : View × Out :=
  match V.pub h with
  | some _ => (V, .error EEXIST)
  | none => ({ V with pub := upd V.pub h (some x) }, .ok 0)

theorem dma_live {s : Sys} (g : Good c s) {f d} (h : s.dma f = some d) : s.mem.live f = true := by
  obtain ⟨_, hw⟩ := g.2.2 f d h; exact mapped_live c g hw

theorem dead_no_dma {s : Sys} (g : Good c s) {f} (hf : s.mem.live f = false) : s.dma f = none := by
  cases e : s.dma f with
  | none => rfl
  | some d => rw [dma_live c g e] at hf; cases hf

theorem shared_no_dma {s : Sys} (g : Good c s) {f} (hf : s.mem.shared f = true) : s.dma f = none := by
  cases e : s.dma f with
  | none => rfl
  | some d =>
    obtain ⟨_, hw⟩ := g.2.2 f d e
    rw [priv_not_shared c g hw] at hf; cases hf

/-- `u`'s memory view after a change at its own `va` only. -/
theorem memv_upd {s t : Sys} {u va : Nat} {E}
    (h1 : (t.mem.map u va).map (fun p => (p.2, t.cont p.1, t.dma p.1)) = E)
    (h2 : ∀ w, w ≠ va → t.mem.map u w = s.mem.map u w)
    (h3 : ∀ w g b, w ≠ va → s.mem.map u w = some (g, b) → t.cont g = s.cont g ∧ t.dma g = s.dma g) :
    (view c u t).mem = upd (view c u s).mem va E := by
  funext w; simp only [view, upd]; split
  · next e => subst e; exact h1
  · next ne =>
    rw [h2 w ne]; cases e : s.mem.map u w with
    | none => rfl
    | some q => obtain ⟨g, b⟩ := q; obtain ⟨a, b⟩ := h3 w g b ne e; simp [a, b]

/-- Other `va`s of `u` never reach `u`'s private frame at `va`. -/
theorem other_va {s : Sys} (g : Good c s) {u va f} (hm : s.mem.map u va = some (f, false)) :
    ∀ w g' b, w ≠ va → s.mem.map u w = some (g', b) → g' ≠ f := by
  rintro w g' b ne h rfl; exact ne (priv_unique c g hm h).2.1

theorem View.ext' {A B : View} (h1 : A.mem = B.mem) (h2 : A.pub = B.pub) (h3 : A.fs = B.fs)
    (h4 : A.pids = B.pids) (h5 : A.used = B.used) (h6 : A.rng = B.rng) : A = B := by
  cases A; cases B; simp_all

theorem pub_keep {s : Sys} {u f x} (hn : ∀ h, s.cas h ≠ some f) :
    (view c u { s with cont := upd s.cont f x }).pub = (view c u s).pub := by
  funext h; simp only [view]; cases e : s.cas h with
  | none => rfl
  | some f' =>
    have : f' ≠ f := by rintro rfl; exact hn h e
    simp [upd, this]

theorem priv_not_cas {s : Sys} (g : Good c s) {u va f} (hv : s.mem.map u va = some (f, false)) :
    ∀ h, s.cas h ≠ some f := by
  intro h e; have := g.2.1 _ _ e; rw [priv_not_shared c g hv] at this; cases this

/-- **Per-tenant refinement**: the composed kernel, observed by `u`, is `vstep`. -/
theorem tstep_view {s : Sys} (g : Good c s) (u : Nat) (o : TOp) :
    (view c u (tstep c u o s).1, (tstep c u o s).2) = vstep c u o (view c u s) := by
  have vm : ∀ va, (view c u s).mem va = (s.mem.map u va).map fun p => (p.2, s.cont p.1, s.dma p.1) :=
    fun _ => rfl
  cases o with
  | mmap va =>
    simp only [tstep, vstep, vm]
    cases hv : s.mem.map u va with
    | some q => rfl
    | none =>
      have hl := c.fresh_ok s.mem
      have i := dead_invisible c g hl (v := u)
      have hd := dead_no_dma c g hl
      simp only [Option.map_none]
      have hu : (view c u s).used = s.used u := rfl
      rw [hu]
      split
      · refine Prod.ext (View.ext' ?_ ?_ rfl rfl (by simp [view, upd]) rfl) rfl
        · exact memv_upd c (by simp [mapAt, upd, hd]) (by intro w ne; simp [mapAt, ne])
            (fun w g' b _ h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩)
        · funext h; simp only [view]; cases e : s.cas h with
          | none => rfl
          | some f => simp [upd, i.2 _ _ e]
      · rfl
  | munmap va =>
    simp only [tstep, vstep, vm]
    cases hv : s.mem.map u va with
    | none => rfl
    | some q =>
      obtain ⟨f, b⟩ := q
      cases b with
      | true =>
        refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl) rfl
        exact memv_upd c (by simp [mapAt]) (by intro w ne; simp [mapAt, ne]) (fun _ _ _ _ _ => ⟨rfl, rfl⟩)
      | false =>
        cases hd : s.dma f with
        | some d => simp [hd]
        | none =>
          simp only [hd, Option.map_some]
          refine Prod.ext (View.ext' ?_ rfl rfl rfl (by simp [view, upd]) rfl) rfl
          exact memv_upd c (by simp [mapAt]) (by intro w ne; simp [mapAt, ne]) (fun _ _ _ _ _ => ⟨rfl, rfl⟩)
  | load va =>
    simp only [tstep, vstep, vm]
    cases hv : s.mem.map u va with
    | none => rfl
    | some q => rfl
  | store va x =>
    simp only [tstep, vstep, vm]
    cases hv : s.mem.map u va with
    | none => rfl
    | some q =>
      obtain ⟨f, b⟩ := q
      cases b with
      | true => rfl
      | false =>
        refine Prod.ext (View.ext' ?_ (pub_keep c (priv_not_cas c g hv)) rfl rfl rfl rfl) rfl
        exact memv_upd c (by simp [hv, upd]) (fun _ _ => rfl)
          (fun w g' b ne h => ⟨by simp [upd, other_va c g hv w g' b ne h], rfl⟩)
  | mapCas va h =>
    simp only [tstep, vstep, vm]
    have vp : (view c u s).pub h = (s.cas h).map s.cont := rfl
    rw [vp]
    cases hc : s.cas h with
    | none => rfl
    | some f =>
      cases hv : s.mem.map u va with
      | some q => rfl
      | none =>
        have hd := shared_no_dma c g (g.2.1 _ _ hc)
        refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl) rfl
        exact memv_upd c (by simp [mapAt, hd]) (by intro w ne; simp [mapAt, ne]) (fun _ _ _ _ _ => ⟨rfl, rfl⟩)
  | fsRead p =>
    simp only [tstep, vstep]
    by_cases hp : underP p (c.root u) = true
    · have vf : (view c u s).fs p = s.fs p := by simp [view, hp]
      simp only [hp, if_true, vf]; cases s.fs p <;> rfl
    · simp [hp]
  | fsWrite p x =>
    simp only [tstep, vstep]
    by_cases hp : underP p (c.root u) = true
    · simp only [hp, if_true]
      refine Prod.ext (View.ext' rfl rfl ?_ rfl rfl rfl) rfl
      funext q; by_cases e : q = p
      · subst e; simp [view, hp]
      · simp [view, e]
    · simp [hp]
  | spawn pid =>
    simp only [tstep, vstep]
    by_cases hp : c.pidT pid = u
    · have vp : (view c u s).pids pid = some (s.alive pid, s.mail pid) := by simp [view, hp]
      rw [vp]
      cases ha : s.alive pid
      · simp only [hp, ha, and_self, if_true]
        refine Prod.ext (View.ext' rfl rfl rfl ?_ rfl rfl) rfl
        funext q; by_cases e : q = pid
        · subst e; simp [view, upd, hp]
        · simp [view, upd, e]
      · simp [ha]
    · have vp : (view c u s).pids pid = none := by simp [view, hp]
      rw [vp]; simp [hp]
  | kill pid bit =>
    simp only [tstep, vstep]
    by_cases hp : c.pidT pid = u
    · have vp : (view c u s).pids pid = some (s.alive pid, s.mail pid) := by simp [view, hp]
      rw [vp]
      cases ha : s.alive pid
      · simp [ha]
      · simp only [hp, ha, and_self, if_true]
        refine Prod.ext (View.ext' rfl rfl rfl ?_ rfl rfl) rfl
        funext q; by_cases e : q = pid
        · subst e; simp [view, upd, hp, ha]
        · simp [view, upd, e]
    · have vp : (view c u s).pids pid = none := by simp [view, hp]
      rw [vp]; simp [hp]
  | takeMail pid =>
    simp only [tstep, vstep]
    by_cases hp : c.pidT pid = u
    · have vp : (view c u s).pids pid = some (s.alive pid, s.mail pid) := by simp [view, hp]
      rw [vp]; simp only [hp, if_true]
      refine Prod.ext (View.ext' rfl rfl rfl ?_ rfl rfl) rfl
      funext q; by_cases e : q = pid
      · subst e; simp [view, upd, hp]
      · simp [view, upd, e]
    · have vp : (view c u s).pids pid = none := by simp [view, hp]
      rw [vp]; simp [hp]
  | dmaGrant d va =>
    simp only [tstep, vstep, vm]
    by_cases hdu : c.domT d = u
    · simp only [hdu, if_true]
      cases hv : s.mem.map u va with
      | none => rfl
      | some q =>
        obtain ⟨f, b⟩ := q
        cases b with
        | true => rfl
        | false =>
          cases hd : s.dma f with
          | some d' => simp only [hd, Option.map_some]; by_cases e : d' = d <;> simp [e]
          | none =>
            simp only [hd, Option.map_some]
            refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl) rfl
            exact memv_upd c (by simp [hv, upd]) (fun _ _ => rfl)
              (fun w g' b ne h => ⟨rfl, by simp [upd, other_va c g hv w g' b ne h]⟩)
    · simp [hdu]
  | dmaRevoke d va =>
    simp only [tstep, vstep, vm]
    by_cases hdu : c.domT d = u
    · simp only [hdu, if_true]
      cases hv : s.mem.map u va with
      | none => rfl
      | some q =>
        obtain ⟨f, b⟩ := q
        cases b with
        | true => rfl
        | false =>
          cases hd : s.dma f with
          | none => simp only [hd, Option.map_some]; simp
          | some d' =>
            simp only [hd, Option.map_some]
            by_cases e : d' = d
            · subst e
              simp only [if_true]
              refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl) rfl
              exact memv_upd c (by simp [hv, upd]) (fun _ _ => rfl)
                (fun w g' b ne h => ⟨rfl, by simp [upd, other_va c g hv w g' b ne h]⟩)
            · simp [e]
    · simp [hdu]
  | dmaWrite d va x =>
    simp only [tstep, vstep, vm]
    by_cases hdu : c.domT d = u
    · simp only [hdu, if_true]
      cases hv : s.mem.map u va with
      | none => rfl
      | some q =>
        obtain ⟨f, b⟩ := q
        cases b with
        | true => rfl
        | false =>
          cases hd : s.dma f with
          | none => simp only [hd, Option.map_some]; simp
          | some d' =>
            simp only [hd, Option.map_some]
            by_cases e : d' = d
            · subst e
              simp only [if_true]
              refine Prod.ext (View.ext' ?_ (pub_keep c (priv_not_cas c g hv)) rfl rfl rfl rfl) rfl
              exact memv_upd c (by simp [hv, hd, upd]) (fun _ _ => rfl)
                (fun w g' b ne h => ⟨by simp [upd, other_va c g hv w g' b ne h], rfl⟩)
            · simp [e]
    · simp [hdu]
  | getrandom => refine Prod.ext (View.ext' rfl rfl rfl rfl rfl ?_) rfl; simp [tstep, vstep, view, upd]
  | reseed e => refine Prod.ext (View.ext' rfl rfl rfl rfl rfl ?_) rfl; simp [tstep, vstep, view, upd]

theorem publish_view {s : Sys} (g : Good c s) (u h x : Nat) :
    (view c u (step c (.publish h x) s).1, (step c (.publish h x) s).2) = vpublish h x (view c u s) := by
  simp only [step, vpublish]
  have vp : (view c u s).pub h = (s.cas h).map s.cont := rfl
  rw [vp]
  cases hc : s.cas h with
  | some f => rfl
  | none =>
    have hl := c.fresh_ok s.mem
    have i := dead_invisible c g hl (v := u)
    simp only [Option.map_none]
    refine Prod.ext (View.ext' ?_ ?_ rfl rfl rfl rfl) rfl
    · funext w; simp only [view]; cases e : s.mem.map u w with
      | none => rfl
      | some q => obtain ⟨f, b⟩ := q; simp [upd, i.1 _ _ _ e]
    · funext h'; simp only [view, upd]; by_cases e : h' = h
      · subst e; simp [upd]
      · cases e' : s.cas h' with
        | none => simp [e, e']
        | some f => simp [e, e', upd, i.2 _ _ e']

/-- Consistency (confidentiality): `u`'s result and next view are a function of
`u`'s current view. -/
theorem consistent {s1 s2 : Sys} (g1 : Good c s1) (g2 : Good c s2) {u : Nat}
    (hv : view c u s1 = view c u s2) (o : Op) (ho : ∀ v o', o = .t v o' → v = u) :
    view c u (step c o s1).1 = view c u (step c o s2).1 ∧ (step c o s1).2 = (step c o s2).2 := by
  cases o with
  | t v o' =>
    have := ho v o' rfl; subst this
    have e1 := tstep_view c g1 v o'; have e2 := tstep_view c g2 v o'
    rw [hv] at e1; rw [← e2] at e1
    exact ⟨(Prod.mk.inj e1).1, (Prod.mk.inj e1).2⟩
  | publish h x =>
    have e1 := publish_view c g1 u h x; have e2 := publish_view c g2 u h x
    rw [hv] at e1; rw [← e2] at e1
    exact ⟨(Prod.mk.inj e1).1, (Prod.mk.inj e1).2⟩

def run : List Op → Sys → Sys
  | [], s => s
  | o :: tr, s => run tr (step c o s).1

/-- Kernel → `u` outputs: results of `u`'s own syscalls and of public publications. -/
def outs (u : Nat) : List Op → Sys → List Out
  | [], _ => []
  | o@(.t v _) :: tr, s =>
    if v = u then (step c o s).2 :: outs u tr (step c o s).1 else outs u tr (step c o s).1
  | o@(.publish _ _) :: tr, s => (step c o s).2 :: outs u tr (step c o s).1

/-- Remove every other tenant's syscalls. -/
def purge (u : Nat) : List Op → List Op
  | [] => []
  | .t v o :: tr => if v = u then .t v o :: purge u tr else purge u tr
  | .publish h x :: tr => .publish h x :: purge u tr

theorem good_run {s : Sys} (g : Good c s) : ∀ tr, Good c (run c tr s)
  | [] => g
  | o :: tr => good_run (good_step c g o) tr

theorem ni_gen (hroots : RootsDisjoint c) (u : Nat) : ∀ (tr : List Op) {s1 s2 : Sys},
    Good c s1 → Good c s2 → view c u s1 = view c u s2 →
    view c u (run c tr s1) = view c u (run c (purge u tr) s2) ∧
      outs c u tr s1 = outs c u (purge u tr) s2
  | [], _, _, _, _, hv => ⟨hv, rfl⟩
  | .t v o :: tr, s1, s2, g1, g2, hv => by
    by_cases e : v = u
    · subst e
      obtain ⟨h1, h2⟩ := consistent c g1 g2 hv (.t v o) (by intro _ _ h; cases h; rfl)
      have ih := ni_gen hroots v tr (good_step c g1 _) (good_step c g2 _) h1
      simp only [run, outs, purge, if_true]
      exact ⟨ih.1, by rw [h2, ih.2]⟩
    · have hr := respect c hroots g1 e o
      have ih := ni_gen hroots u tr (good_step c g1 (.t v o)) g2 (by
        show view c u (tstep c v o s1).1 = _; rw [hr]; exact hv)
      simp only [run, outs, purge, e, if_false]
      exact ih
  | .publish h x :: tr, s1, s2, g1, g2, hv => by
    obtain ⟨h1, h2⟩ := consistent c g1 g2 hv (.publish h x) (by intro _ _ h; cases h)
    have ih := ni_gen hroots u tr (good_step c g1 _) (good_step c g2 _) h1
    simp only [run, outs, purge]
    exact ⟨ih.1, by rw [h2, ih.2]⟩

/-- **Tenant noninterference (top-level composed theorem).** Under A1 (`IsoCfg.fresh_ok`,
allocator), C2 (`RootsDisjoint`), and C3 (pid partition, built into `IsoCfg.pidT`), for
every interleaving `tr` of all tenants' syscalls and CAS publications, tenant `u`'s
outputs and final view (memory through its own page tables with contents and DMA
state, files under its root, its pids and signal mail, quota usage, CSPRNG) are
exactly those of the run in which no other tenant did anything. So no tenant's
syscalls can read or affect another tenant's memory, files, PIDs, or DMA. -/
theorem noninterference (hroots : RootsDisjoint c) (u : Nat) (tr : List Op) :
    view c u (run c tr init0) = view c u (run c (purge u tr) init0) ∧
      outs c u tr init0 = outs c u (purge u tr) init0 :=
  ni_gen c hroots u tr (good_init c) (good_init c) rfl

/-! Per-resource corollaries (one step of tenant `u`, any other tenant `v`). -/

theorem memory_isolated (hroots : RootsDisjoint c) {s : Sys} (g : Good c s) {u v} (huv : u ≠ v)
    (o : TOp) (va : Nat) :
    ((tstep c u o s).1.mem.map v va).map (fun p => (p.2, (tstep c u o s).1.cont p.1)) =
      (s.mem.map v va).map (fun p => (p.2, s.cont p.1)) := by
  have := congrArg (fun V => (V.mem va).map fun q => (q.1, q.2.1)) (respect c hroots g huv o)
  simp only [view, Option.map_map] at this; exact this

theorem files_isolated (hroots : RootsDisjoint c) {s : Sys} (g : Good c s) {u v} (huv : u ≠ v)
    (o : TOp) {p} (hp : underP p (c.root v) = true) : (tstep c u o s).1.fs p = s.fs p := by
  have := congrArg (fun V => V.fs p) (respect c hroots g huv o)
  simpa [view, hp] using this

theorem pids_isolated (hroots : RootsDisjoint c) {s : Sys} (g : Good c s) {u v} (huv : u ≠ v)
    (o : TOp) {pid} (hp : c.pidT pid = v) :
    (tstep c u o s).1.alive pid = s.alive pid ∧ (tstep c u o s).1.mail pid = s.mail pid := by
  have := congrArg (fun V => V.pids pid) (respect c hroots g huv o)
  simpa [view, hp] using this

/-- DMA: in every reachable state a granted frame is privately mapped by the
domain's tenant and by nobody else (`dma_ledger::lemma_exclusive` + `sep`), and
no other tenant's syscall (including its devices' DMA) changes it. -/
theorem dma_isolated {s : Sys} (g : Good c s) {f d} (h : s.dma f = some d) :
    (∃ va, s.mem.map (c.domT d) va = some (f, false)) ∧
      ∀ v w b, s.mem.map v w = some (f, b) → v = c.domT d := by
  obtain ⟨va, hva⟩ := g.2.2 f d h
  exact ⟨⟨va, hva⟩, fun v w b hm => (priv_unique c g hva hm).1⟩

theorem reachable_good (tr : List Op) : Good c (run c tr init0) := good_run c (good_init c) tr

/-- The memory component of every reachable composed state is reachable in
`RustAddrSpace` (only Rust-admitted page-table/frame steps), so `sep` holds. -/
theorem reachable_mem (tr : List Op) : Reach (run c tr init0).mem := (reachable_good c tr).1

theorem under_mono {p a b : List Nat} (ha : a ≠ [0x2f]) (hb : b ≠ [0x2f])
    (hpa : underP p a = true) (hpb : underP p b = true) (h : a.length ≤ b.length) :
    underP b a = true := by
  simp only [underP, ha, hb, ite_false, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq,
    List.isPrefixOf_iff_prefix] at hpa hpb ⊢
  have hab := List.prefix_of_prefix_length_le hpa.1 hpb.1 h
  refine ⟨hab, ?_⟩
  rcases Nat.lt_or_eq_of_le h with hl | hl
  · right
    rcases hpa.2 with e | e
    · obtain ⟨s, hs⟩ := hpb.1; have := congrArg List.length hs; simp at this; omega
    · obtain ⟨s, hs⟩ := hpb.1
      rw [← hs, List.getElem?_append_left hl] at e; exact e
  · left; exact hl.symm

/-- **C2 reduced to a per-pair configuration check**: tenant roots are
disjoint subtrees as soon as no root is `/` and no root is under another
(`mount_path::under_spec` on the roots themselves, decidable at mount time). -/
theorem roots_disjoint_of_siblings (hne : ∀ u, c.root u ≠ [0x2f])
    (hsib : ∀ u v, u ≠ v → underP (c.root v) (c.root u) = false) : RootsDisjoint c := by
  intro u v p huv hu hv
  rcases Nat.le_total (c.root u).length (c.root v).length with h | h
  · have := under_mono (hne u) (hne v) hu hv h; rw [hsib u v huv] at this; cases this
  · have := under_mono (hne v) (hne u) hv hu h; rw [hsib v u (Ne.symm huv)] at this; cases this

/-- `noninterference` with C2 replaced by the per-pair root check. -/
theorem noninterference_siblings (hne : ∀ u, c.root u ≠ [0x2f])
    (hsib : ∀ u v, u ≠ v → underP (c.root v) (c.root u) = false) (u : Nat) (tr : List Op) :
    view c u (run c tr init0) = view c u (run c (purge u tr) init0) ∧
      outs c u tr init0 = outs c u (purge u tr) init0 :=
  noninterference c (roots_disjoint_of_siblings c hne hsib) u tr


end

open FormLang.RustGen in
/-- **Drift gate.** The exact Verus/Kani statements whose content the model's
assumptions rest on (see the header map). `isolationFacts` is regenerated from
the Rust sources by `sidedoor-lean-extract.py`; any edit to a pinned spec,
lemma, signature or harness breaks this `rfl` (and the `--check` gate). -/
theorem isolation_facts_pinned : isolationFacts = [
  ("frame_spec.rs::quiescent", "fn quiescent(s: FrameModel, f: u64) -> bool { cnt(s.ptes, f) == 0 && !s.tlb_pending.contains(f) && cnt(s.pins, f) == 0 }"),
  ("frame_spec.rs::lemma_tlb_ack", "fn lemma_tlb_ack(s: FrameModel, f: u64) requires inv(s), ensures inv(tlb_ack(s, f)),"),
  ("pt_core.rs::lemma_cross_root", "fn lemma_cross_root<M: TableMemory>(o: M, f: M, a: u64, va: u64, kmax: int, b: u64) requires wf(o, b), path_effect(o, f, a, va, kmax), off_path(o, a, va, b), 0 <= kmax <= 3, ensures mmu_view_same(o, f, b), forall|v: u64| #[trigger] view(f, b, v) == view(o, b, v),"),
  ("quota_step.rs::charge_spec", "fn charge_spec(used: u64, n: u64, max: u64) -> Option<u64> { if used as int + n as int <= max as int { Some((used + n) as u64) } else { None } }"),
  ("quota_step.rs::charge_step", "verus_spec(r => ensures r == charge_spec(used, n, max), ))] fn charge_step(used: u64, n: u64, max: u64) -> Option<u64>"),
  ("quota_step.rs::uncharge_step", "verus_spec(r => ensures r == uncharge_spec(used, n), ))] fn uncharge_step(used: u64, n: u64) -> Option<u64>"),
  ("quota_step.rs::lemma_history", "fn lemma_history(used: u64, max: u64, ops: Seq<Op>) ensures run(used, max, ops).0 as int == used as int + net(used, max, ops), ops.len() > 0 ==> match ops.last() { Op::Charge(n) => { let (u, m) = run(used, max, ops.drop_last()); charge_spec(u, n, m).is_some() ==> run(used, max, ops).0 <= m }, _ => true, }, decreases ops.len(),"),
  ("mount_path.rs::under_spec", "fn under_spec(path: Seq<u8>, prefix: Seq<u8>) -> bool { if is_root(prefix) { path.len() > 0 && path[0] == 0x2f } else { path.len() >= prefix.len() && path.subrange(0, prefix.len() as int) =~= prefix && (path.len() == prefix.len() || path[prefix.len() as int] == 0x2f) } }"),
  ("mount_path.rs::lemma_resolve_contained", "fn lemma_resolve_contained(path: Seq<u8>, t: Seq<u8>, src: Seq<u8>) requires contained(path), contained(t), contained(src), under_spec(path, t), ensures contained(join_spec(src, rest_spec(path, t))), under_spec(join_spec(src, rest_spec(path, t)), src),"),
  ("mount_path.rs::is_under_bytes", "verus_spec(r => ensures r == under_spec(path@, prefix@), ))] fn is_under_bytes(path: &[u8], prefix: &[u8]) -> bool"),
  ("mount_path.rs::is_normalized_bytes", "verus_spec(r => ensures r == contained(p@), ))] fn is_normalized_bytes(p: &[u8]) -> bool"),
  ("rng_core.rs::lemma_mix_injective", "fn lemma_mix_injective(s: St, e: St, f: St, epoch: u64, k: nat) requires e != f, ensures iter(mix_spec(s, e, epoch), k) != iter(mix_spec(s, f, epoch), k),"),
  ("rng_core.rs::lemma_never_converge", "fn lemma_never_converge(x: St, y: St, k: nat) requires x != y, ensures iter(x, k) != iter(y, k), decreases k,"),
  ("rng_core.rs::reseed_mix", "verus_spec( ensures (final(s)[0], final(s)[1], final(s)[2], final(s)[3]) == mix_spec( (old(s)[0], old(s)[1], old(s)[2], old(s)[3]), (e[0], e[1], e[2], e[3]), epoch), ))] fn reseed_mix(s: &mut [u64; 4], e: [u64; 4], epoch: u64)"),
  ("coresched.rs::inv", "fn inv(w: u64, held: Map<int, u64>) -> bool { &&& held.dom().finite() &&& holders(w) == held.dom().len() &&& forall|c: int| #[trigger] held.contains_key(c) ==> held[c] == owner_of(w) && held[c] != NO_TENANT &&& owner_of(w) <= MAX_TENANT }"),
  ("coresched.rs::lemma_no_two_tenants", "fn lemma_no_two_tenants(w: u64, held: Map<int, u64>, a: int, b: int) requires inv(w, held), held.contains_key(a), held.contains_key(b), ensures held[a] == held[b],"),
  ("coresched.rs::lemma_every_execution", "fn lemma_every_execution(steps: Seq<Step>, s: (u64, Map<int, u64>)) requires inv(s.0, s.1), ensures inv(run(s, steps).0, run(s, steps).1), decreases steps.len(),"),
  ("coresched.rs::core_claim", "verus_spec(res => ensures res == claim_spec(word, tenant), ))] fn core_claim(word: u64, tenant: u64) -> Option<u64>"),
  ("tlb_ack.rs::lemma_trace_acked_implies_flushed", "fn lemma_trace_acked_implies_flushed( tr: Seq<St>, n: int, k: int, me: int, target: spec_fn(int) -> bool, g: int, ) requires tr.len() > 0, init(tr[0], n), 0 <= k < tr.len(), forall|j: int| 0 <= j < tr.len() - 1 ==> step(#[trigger] tr[j], tr[j + 1], n), all_acked(tr[k], n, me, target, g), ensures all_flushed(tr[k], n, me, target, g),"),
  ("tlb_ack.rs::blocks", "verus_spec(r => ensures r == (c != me && target && acked < g), ))] fn blocks(c: usize, me: usize, target: bool, acked: u64, g: u64) -> bool"),
  ("pcid_reuse.rs::lemma_loaded_entries_current", "fn lemma_loaded_entries_current(s: St, c: int, p: int, e: (int, int, nat)) requires inv(s), !(s.pending)(c, p), s.tlb.contains(e), e.0 == c, e.1 == p, ensures e.2 == s.epoch[p],"),
  ("kpti_plan.rs::in_span", "verus_spec(r => ensures r == overlaps(va, start, len), ))] fn in_span(va: u64, start: u64, len: u64) -> bool"),
  ("kpti_plan.rs::stack_top_page", "verus_spec(r => ensures match r { Some(p) => aligned(p) && top >= ENTRY_FRAME_MAX && p <= top - ENTRY_FRAME_MAX && (top as int) + (slot as int) <= (p as int) + 4096, None => true, }, ))] fn stack_top_page(top: u64, slot: u64) -> Option<u64>"),
  ("dma_ledger.rs::owns", "fn owns(&self, p: u64, d: u16) -> bool { exists|i: int| 0 <= i < self.len && self.pfn@[i] == p && self.did@[i] == d }"),
  ("dma_ledger.rs::lemma_exclusive", "fn lemma_exclusive<const N: usize>(l: &DmaLedger<N>, p: u64, d1: u16, d2: u16) requires l.wf(), l.owns(p, d1), l.owns(p, d2), ensures d1 == d2,"),
  ("dma_ledger.rs::grant", "verus_spec(r => requires old(self).wf(), ensures final(self).wf(), r == Ok::<(), DmaError>(()) ==> final(self).owns(pfn, did) && final(self).same_except(old(self), pfn), r == Ok::<(), DmaError>(()) ==> forall|d: u16| final(self).owns(pfn, d) ==> d == did, r != Ok::<(), DmaError>(()) ==> *final(self) == *old(self), r == Err::<(), DmaError>(DmaError::Conflict) ==> exists|d: u16| d != did && old(self).owns(pfn, d), r == Err::<(), DmaError>(DmaError::Full) ==> old(self).spec_len() == N, r == Err::<(), DmaError>(DmaError::Full) || r == Err::<(), DmaError>(DmaError::Conflict) || r == Ok::<(), DmaError>(()), (exists|d: u16| d != did && old(self).owns(pfn, d)) ==> r == Err::<(), DmaError>(DmaError::Conflict), ))] fn grant(&mut self, did: u16, pfn: u64) -> Result<(), DmaError>"),
  ("dma_ledger.rs::revoke", "verus_spec(r => requires old(self).wf(), ensures final(self).wf(), r == old(self).owns(pfn, did), r ==> !final(self).tracked_pfn(pfn) && final(self).same_except(old(self), pfn), !r ==> *final(self) == *old(self), ))] fn revoke(&mut self, did: u16, pfn: u64) -> bool"),
  ("idle_timer.rs::idle_timer_plan", "verus_spec(r => ensures counts_per_ms == 0 ==> r == IdleTimer::Keep, counts_per_ms != 0 && left_ns.is_none() ==> r == IdleTimer::Off, counts_per_ms != 0 && left_ns.is_some() ==> (match r { IdleTimer::OneShot(c) => c >= 1 && (c == 1 || (c as int) * 1_000_000 <= (left_ns.unwrap() as int) * (counts_per_ms as int)), _ => false, }), ))] fn idle_timer_plan(left_ns: Option<u64>, counts_per_ms: u32) -> IdleTimer"),
  ("sigmail.rs::prove_take_only_own_mail", "fn prove_take_only_own_mail() { let p: i64 = kani::any(); let q: i64 = kani::any(); kani::assume(p != q); let ops: [(bool, bool, u8, u8); 3] = kani::any(); let mut m = SigMail::new(); let mut want_sigs = 0u64; let mut want_unpark: Vec<(u64, u64)> = Vec::new(); let mut q_sigs = 0u64; let mut q_unpark: Vec<(u64, u64)> = Vec::new(); let mut i = 0; while i < ops.len() { let (to_p, sig, a, b) = ops[i]; let pid = if to_p { p } else { q }; if sig { m.post_signal(pid, 1u64 << (a % 64)); if to_p { want_sigs |= 1u64 << (a % 64); } else { q_sigs |= 1u64 << (a % 64); } } else { m.post_unpark(pid, a as u64, b as u64); if to_p { want_unpark.push((a as u64, b as u64)); } else { q_unpark.push((a as u64, b as u64)); } } i += 1; } let got = m.take(p); assert!(got.sigs == want_sigs); assert!(same_unparks(&got.unpark, &want_unpark)); assert!(got.unpark == want_unpark); let other = m.take(q); assert!(other.sigs == q_sigs); assert!(other.unpark == q_unpark); assert!(m.queued() == 0); }")
] := rfl

end FormLang.RustIsolation
