import RkProofs.RustAddrSpace
import RkProofs.RustIsolationGen

/-!
# (i) Composed tenant isolation / noninterference over the Rust-pinned facts

One abstract kernel machine whose state is the product of the per-module
states that the Rust kernel proves things about, and whose tenant syscalls
are guarded exactly by those (pinned) facts. The guards and per-tenant state
updates are **extracted** from the Rust bodies into `RustIsolationGen`
(`scripts/isolation_ops_lean.py`, fail-closed): `chargeStep`/`unchargeStep`
(`quota_step`), `underSpec` (`mount_path::under_spec`, which
`is_under_bytes` is verified to compute), `admitRoot`
(`tenant_roots::TenantRoots::admit`), `pidAlloc` (`pid_space::PidSpace::alloc`),
`cpuCharge`/`statStep` (`cpu_acct`). A semantic change to one of those Rust
bodies changes the Lean definition the machine runs (mutants in
`scripts/verify-isolation-lean.sh`).

| component | Rust fact (pinned in `RustGen.isolationFacts` / extracted in `RustIsolationGen`) |
|---|---|
| `mem : AS` (page tables + frames) | `RustAddrSpace.Step` (frame_spec FA-1..4, `lemma_cross_root`, `soft_bits_admitted`), invariant `Inv` |
| frame reuse after unmap | `frame_spec::quiescent` + `lemma_tlb_ack`, `tlb_ack::lemma_trace_acked_implies_flushed`, `pcid_reuse::lemma_loaded_entries_current` (hardware refinement H2) |
| `used` (memory.max) | extracted `quota_step::charge_step` / `uncharge_step` (pinned `charge_spec`, `lemma_history`) |
| `fs` (backing store) under admitted roots | extracted `mount_path::under_spec`, `tenant_roots::admit` (Verus `wf`), pinned `lemma_resolve_contained` |
| `rng` (per-tenant CSPRNG) | `rng_core::reseed_mix`, `lemma_mix_injective`, `lemma_never_converge` |
| `pt` (per-tenant pid namespace, signal mail) | extracted `pid_space::PidSpace::alloc` + `sigmail::prove_take_only_own_mail` (Kani) |
| `shm` (writable `FLAG_SHM` segments) | per-tenant segment table, charged through `charge_step` |
| `acct` (cgroup v2 `cpu.stat`) | extracted `cpu_acct::charge_step` / `stat_step` (Verus `lemma_tenant_conservation`, `lemma_step_bills_only_running`) |
| `dma` (IOMMU ledger) | `dma_ledger::owns`, `grant`, `revoke`, `lemma_exclusive` |
| SMT / kernel mappings | `coresched::inv`, `lemma_no_two_tenants`, `lemma_every_execution`, `core_claim`; `kpti_plan::in_span`, `stack_top_page` (hardware refinement H3, H4) |
| idle | `idle_timer::idle_timer_plan` (availability only; not used for NI) |

Main results (0 sorry, standard axioms only, checked by
`scripts/verify-lean-link.sh` in rust-kernel):

* `good_step`: the composed invariant `Good` holds in every reachable state,
  and every memory transition is a `RustAddrSpace.Step`.
* `respect` (integrity): a syscall of tenant `u` leaves tenant `v`'s view
  (memory, contents and DMA state, files under its admitted root, its pid
  namespace and mail, its shm segments, its quota usage, its cgroup CPU
  account and CSPRNG) unchanged.
* `consistent` (confidentiality): the result and the post-view of `u`'s
  syscall depend only on `u`'s pre-view (plus the public CAS layer).
* `noninterference`: for every trace, `u`'s outputs and final view are the same
  as in the trace with every other tenant's syscalls removed.
* `roots_disjoint` (C2, discharged): roots that went through the extracted
  `admitRoot` are disjoint subtrees; `pids_isolated` (C3, discharged): pids
  live in the caller's own namespace, allocated by the extracted `pidAlloc`.
* `quota_reach`, `pid_reach`, `spawn_first`, `cpuCharge_exact`, `statStep_mono`:
  properties of the extracted ops (so their mutants break the proofs).

Remaining hypotheses of `noninterference`:

* **A1 allocator** (`IsoCfg.fresh_ok`): the frame allocator returns a non-live
  frame (`frame_spec::lemma_alloc`) and never fails for an in-quota request
  (capacity: sum of tenant `memory.max` + CAS fits physical memory).

Hardware refinement assumptions (not Lean hypotheses; docs/LEAN-RUST-LINK.md):
H1 MMU, H2 TLB, H3 SMT, H4 KPTI, H5 IOMMU, H6 entropy.

Not covered (honest): timing/cache channels beyond H3 (including the wall
clock a tenant could read between its own `run` slices); the shared CAS layer
is public by design; `shm` is modelled as a per-tenant segment object, not
as aliased frames in `AS` (a writable `FLAG_SHM` frame is shared only among
one tenant's own mappings, which this tenant-level view does not distinguish).
-/

namespace FormLang.RustIsolation
open FormLang FormLang.RustGen FormLang.RustAddrSpace
open FormLang.RustIsolationGen (chargeStep unchargeStep isRoot underSpec admitRoot pidAlloc pidBase
  pidLast cpuCharge statStep)

/-- `mount_path::under_spec` on byte lists (`0x2f` = `/`): the extracted `underSpec`. -/
abbrev underP (path pre : List Nat) : Bool := underSpec path pre

/-- The prefix reading of `under_spec`. -/
def underQ (path pre : List Nat) : Bool :=
  if pre = [0x2f] then path.head? == some 0x2f
  else pre.isPrefixOf path && (path.length == pre.length || path[pre.length]? == some 0x2f)

theorem dec_beq (a b : Nat) : decide (a = b) = (a == b) := by
  by_cases h : a = b <;> simp [h]

theorem isRoot_iff (s : List Nat) : isRoot s = true ↔ s = [0x2f] := by
  unfold isRoot
  rcases s with _ | ⟨a, _ | ⟨b, l⟩⟩ <;> simp

theorem underP_eq (path pre : List Nat) : underP path pre = underQ path pre := by
  unfold underP underSpec underQ
  by_cases hr : pre = [0x2f]
  · subst hr
    rcases path with _ | ⟨a, l⟩ <;> simp [isRoot, dec_beq]
  · have : isRoot pre = false := by
      cases e : isRoot pre
      · rfl
      · exact absurd ((isRoot_iff pre).1 e) hr
    simp only [this, hr, if_false, Bool.false_eq_true, ite_false]
    have hp : (decide (path.length ≥ pre.length) && decide (List.take pre.length path = pre))
        = pre.isPrefixOf path := by
      apply Bool.eq_iff_iff.2
      simp only [Bool.and_eq_true, decide_eq_true_eq, List.isPrefixOf_iff_prefix]
      constructor
      · rintro ⟨_, h⟩; rw [List.prefix_iff_eq_take]; exact h.symm
      · intro h; exact ⟨h.length_le, (List.prefix_iff_eq_take.1 h).symm⟩
    rw [hp]
    congr 1
    rw [List.getD_eq_getElem?_getD]
    cases path[pre.length]? <;> simp [dec_beq]

/-! ### C2: tenant roots only enter through the extracted admission -/

/-- Registries reachable from empty by `tenant_roots::TenantRoots::admit`. -/
inductive Admitted (norm : List Nat → Bool) : List (Nat × List Nat) → Prop
  | nil : Admitted norm []
  | admit {reg reg' : List (Nat × List Nat)} {t : Nat} {r : List Nat} :
      Admitted norm reg → admitRoot norm reg t r = .ok reg' → Admitted norm reg'

def rootOf : List (Nat × List Nat) → Nat → Option (List Nat)
  | [], _ => none
  | e :: reg, u => if e.1 = u then some e.2 else rootOf reg u

theorem rootOf_mem : ∀ {reg : List (Nat × List Nat)} {u r}, rootOf reg u = some r → (u, r) ∈ reg
  | [], _, _, h => by cases h
  | e :: reg, u, r, h => by
    unfold rootOf at h; split at h
    · next he => cases h; exact List.mem_cons.2 (Or.inl (by rw [← he]))
    · exact List.mem_cons_of_mem _ (rootOf_mem h)

/-- Two registry entries are disjoint subtrees of distinct tenants. -/
def Sib (a b : Nat × List Nat) : Prop := a.1 ≠ b.1 ∧ underP a.2 b.2 = false ∧ underP b.2 a.2 = false

def RegOk (reg : List (Nat × List Nat)) : Prop := (∀ e ∈ reg, 1 < e.2.length) ∧ reg.Pairwise Sib

theorem admit_ok {norm : List Nat → Bool} {reg reg' t r} (h : RegOk reg)
    (ha : admitRoot norm reg t r = .ok reg') : RegOk reg' := by
  unfold admitRoot at ha
  split at ha
  · cases ha
  next hg =>
  split at ha
  · cases ha
  next hb =>
  cases ha
  have hl : 1 < r.length := by
    simp only [Bool.or_eq_true, Bool.not_eq_true', decide_eq_true_eq, not_or] at hg; omega
  have hany : ∀ e ∈ reg, e.1 ≠ t ∧ underSpec r e.2 = false ∧ underSpec e.2 r = false := by
    intro e he
    have := List.any_eq_false.1 (Bool.eq_false_iff.2 hb) e he
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at this
    exact ⟨this.1.1, Bool.eq_false_iff.2 this.1.2, Bool.eq_false_iff.2 this.2⟩
  refine ⟨?_, ?_⟩
  · intro e he
    rcases List.mem_append.1 he with h1 | h1
    · exact h.1 e h1
    · simp at h1; subst h1; exact hl
  · rw [List.pairwise_append]
    refine ⟨h.2, List.pairwise_singleton _ _, ?_⟩
    intro a ha b hb
    simp at hb; subst hb
    obtain ⟨h1, h2, h3⟩ := hany a ha
    exact ⟨h1, h3, h2⟩

theorem admitted_ok {norm : List Nat → Bool} : ∀ {reg}, Admitted norm reg → RegOk reg
  | _, .nil => ⟨by simp, List.Pairwise.nil⟩
  | _, .admit h ha => admit_ok (admitted_ok h) ha

theorem pairwise_mem {α} {R : α → α → Prop} : ∀ {l : List α}, l.Pairwise R → ∀ {a b},
    a ∈ l → b ∈ l → a ≠ b → R a b ∨ R b a
  | [], _, _, _, ha, _, _ => by cases ha
  | x :: l, h, a, b, ha, hb, hne => by
    rw [List.pairwise_cons] at h
    rcases List.mem_cons.1 ha with rfl | ha'
    · rcases List.mem_cons.1 hb with rfl | hb'
      · exact absurd rfl hne
      · exact Or.inl (h.1 b hb')
    · rcases List.mem_cons.1 hb with rfl | hb'
      · exact Or.inr (h.1 a ha')
      · exact pairwise_mem h.2 ha' hb' hne

/-- Fixed configuration (and the allocator oracle). The tenant roots are no
longer a free function: they are the registry `reg`, built only by the
extracted mount-time admission (`reg_ok`). -/
structure IsoCfg where
  norm : List Nat → Bool
  reg : List (Nat × List Nat)
  reg_ok : Admitted norm reg
  qmax : Nat → Nat
  domT : Nat → Nat
  fresh : AS → Nat
  /-- A1: the allocator returns a frame that is not live (`lemma_alloc`). -/
  fresh_ok : ∀ m : AS, m.live (fresh m) = false
  mixR : Nat → Nat → Nat
  stepR : Nat → Nat

/-- Tenant `u` may name backing path `p`: `p` is under `u`'s admitted root
(a tenant without an admitted root reaches no shared path). -/
def mayFs (c : IsoCfg) (u : Nat) (p : List Nat) : Bool :=
  match rootOf c.reg u with
  | some r => underP p r
  | none => false

theorem under_mono {p a b : List Nat} (ha : a ≠ [0x2f]) (hb : b ≠ [0x2f])
    (hpa : underP p a = true) (hpb : underP p b = true) (h : a.length ≤ b.length) :
    underP b a = true := by
  rw [underP_eq] at hpa hpb ⊢
  simp only [underQ, ha, hb, ite_false, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq,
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

/-- **C2, discharged**: no path is under two tenants' admitted roots. -/
theorem roots_disjoint (c : IsoCfg) {u v p} (huv : u ≠ v) (hu : mayFs c u p = true)
    (hv : mayFs c v p = true) : False := by
  unfold mayFs at hu hv
  split at hu
  · next ru hru =>
    split at hv
    · next rv hrv =>
      have ok := admitted_ok c.reg_ok
      have mu := rootOf_mem hru; have mv := rootOf_mem hrv
      have ne1 : ru ≠ [0x2f] := by rintro rfl; have := ok.1 _ mu; simp at this
      have ne2 : rv ≠ [0x2f] := by rintro rfl; have := ok.1 _ mv; simp at this
      have hne : (u, ru) ≠ (v, rv) := by intro e; cases e; exact huv rfl
      have hs : underP rv ru = false ∧ underP ru rv = false := by
        rcases pairwise_mem ok.2 mu mv hne with ⟨_, h1, h2⟩ | ⟨_, h1, h2⟩
        · exact ⟨h2, h1⟩
        · exact ⟨h1, h2⟩
      rcases Nat.le_total ru.length rv.length with h | h
      · have := under_mono ne1 ne2 hu hv h; rw [hs.1] at this; cases this
      · have := under_mono ne2 ne1 hv hu h; rw [hs.2] at this; cases this
    · cases hv
  · cases hu

/-- Per-tenant pid namespace (`ProcessTable` visible ids / session `PidSpace`). -/
structure PT where
  alive : Nat → Bool
  mail : Nat → Nat
  next : Nat

/-- Per-tenant cgroup v2 CPU account: billed user/system time and the last
reported `cpu.stat` pair. -/
structure Acct where
  user : Nat
  sys : Nat
  last : Nat × Nat

structure Sys where
  mem : AS
  cont : Nat → Nat
  cas : Nat → Option Nat
  fs : List Nat → Option Nat
  pt : Nat → PT
  dma : Nat → Option Nat
  used : Nat → Nat
  rng : Nat → Nat
  shm : Nat → Nat → Option Nat
  acct : Nat → Acct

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
  | spawn | kill (pid bit : Nat) | takeMail (pid : Nat) | exit (pid : Nat)
  | dmaGrant (d va : Nat) | dmaRevoke (d va : Nat) | dmaWrite (d va x : Nat)
  | getrandom | reseed (e : Nat)
  | shmGet (key : Nat) | shmWrite (key x : Nat) | shmRead (key : Nat)
  | run (since now : Nat) (kernel : Bool) | cpuStat (sysField : Bool)

inductive Op
  | t (u : Nat) (o : TOp)
  /-- CAS publication of blob `h` (public layer, observed by all). -/
  | publish (h x : Nat)

def upd {α} (f : Nat → α) (k : Nat) (x : α) : Nat → α := fun g => if g = k then x else f g

def mapAt (m : AS) (u va : Nat) (e : Option (Nat × Bool)) : Nat → Nat → Option (Nat × Bool) :=
  fun v w => if v = u ∧ w = va then e else m.map v w

/-! ### Tenant-local steps (run on the caller's own namespace only) -/

/-- `fork`/`spawn`: the next visible id from the caller's own space (extracted `pidAlloc`). -/
def spawnL (P : PT) : PT × Out :=
  match pidAlloc P.next with
  | (some p, n) => (⟨upd P.alive p true, upd P.mail p 0, n⟩, .ok p)
  | (none, n) => ({ P with next := n }, .error EAGAIN)

def killL (pid bit : Nat) (P : PT) : PT × Out :=
  if P.alive pid then ({ P with mail := upd P.mail pid (P.mail pid ||| bit) }, .ok 0)
  else (P, .error ESRCH)

def takeL (pid : Nat) (P : PT) : PT × Out := ({ P with mail := upd P.mail pid 0 }, .ok (P.mail pid))

def exitL (pid : Nat) (P : PT) : PT × Out :=
  if P.alive pid then ({ P with alive := upd P.alive pid false }, .ok 0) else (P, .error ESRCH)

/-- `shmget`: an existing segment attaches (writable, shared by the tenant's
mappings); a new one is charged to `memory.max` by the extracted `chargeStep`. -/
def shmGetL (qmax used : Nat) (S : Nat → Option Nat) (key : Nat) : (Nat × (Nat → Option Nat)) × Out :=
  match S key with
  | some _ => ((used, S), .ok 0)
  | none =>
    match chargeStep used 1 qmax with
    | some n => ((n, upd S key (some 0)), .ok 1)
    | none => ((used, S), .error EDQUOT)

def shmWriteL (key x : Nat) (S : Nat → Option Nat) : (Nat → Option Nat) × Out :=
  match S key with
  | some _ => (upd S key (some x), .ok 0)
  | none => (S, .error EINVAL)

def shmReadL (key : Nat) (S : Nat → Option Nat) : Out :=
  match S key with
  | some x => .ok x
  | none => .error EINVAL

/-- Run-queue charge of one of the tenant's own slices (extracted `cpuCharge`). -/
def runL (since now : Nat) (kernel : Bool) (A : Acct) : Acct :=
  if kernel then { A with sys := cpuCharge A.sys since now }
  else { A with user := cpuCharge A.user since now }

/-- `cpu.stat` read (extracted `statStep`, clamped against the tenant's own last read). -/
def statL (sysField : Bool) (A : Acct) : Acct × Out :=
  let r := statStep A.last.1 A.last.2 (A.user + A.sys) A.sys
  ({ A with last := r }, .ok (if sysField then r.2 else r.1))

section
variable (c : IsoCfg)

/-- The tenant syscalls (guards and per-tenant updates from the extracted Rust). -/
def tstep (u : Nat) : TOp → Sys → Sys × Out
  | .mmap va, s =>
    match s.mem.map u va with
    | some _ => (s, .error EEXIST)
    | none =>
      match chargeStep (s.used u) 1 (c.qmax u) with
      | some n =>
        let f := c.fresh s.mem
        ({ s with mem := { s.mem with live := fun g => g == f || s.mem.live g,
                                      map := mapAt s.mem u va (some (f, false)) },
                  cont := upd s.cont f 0,          -- frame_scrub: fresh frames are zero
                  used := upd s.used u n }, .ok 0)
      | none => (s, .error EDQUOT)
  | .munmap va, s =>
    match s.mem.map u va with
    | none => (s, .error EINVAL)
    | some (_, true) => ({ s with mem := { s.mem with map := mapAt s.mem u va none } }, .ok 0)
    | some (f, false) =>
      match s.dma f with
      | some _ => (s, .error EBUSY)     -- quiescent: no DMA pin
      | none => ({ s with mem := { s.mem with map := mapAt s.mem u va none,
                                              live := fun g => g != f && s.mem.live g },
                          used := upd s.used u ((unchargeStep (s.used u) 1).getD (s.used u)) }, .ok 0)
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
    if mayFs c u p then
      match s.fs p with
      | some x => (s, .ok x)
      | none => (s, .error ENOENT)
    else (s, .error EACCES)
  | .fsWrite p x, s =>
    if mayFs c u p then ({ s with fs := fun q => if q = p then some x else s.fs q }, .ok 0)
    else (s, .error EACCES)
  | .spawn, s => let r := spawnL (s.pt u); ({ s with pt := upd s.pt u r.1 }, r.2)
  | .kill pid bit, s => let r := killL pid bit (s.pt u); ({ s with pt := upd s.pt u r.1 }, r.2)
  | .takeMail pid, s => let r := takeL pid (s.pt u); ({ s with pt := upd s.pt u r.1 }, r.2)
  | .exit pid, s => let r := exitL pid (s.pt u); ({ s with pt := upd s.pt u r.1 }, r.2)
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
  | .shmGet key, s =>
    let r := shmGetL (c.qmax u) (s.used u) (s.shm u) key
    ({ s with used := upd s.used u r.fst.fst, shm := upd s.shm u r.fst.snd }, r.2)
  | .shmWrite key x, s =>
    let r := shmWriteL key x (s.shm u); ({ s with shm := upd s.shm u r.1 }, r.2)
  | .shmRead key, s => (s, shmReadL key (s.shm u))
  | .run since now k, s => ({ s with acct := upd s.acct u (runL since now k (s.acct u)) }, .ok 0)
  | .cpuStat sf, s => let r := statL sf (s.acct u); ({ s with acct := upd s.acct u r.1 }, r.2)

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
  pt : PT
  used : Nat
  rng : Nat
  shm : Nat → Option Nat
  acct : Acct

def view (u : Nat) (s : Sys) : View where
  mem := fun va => (s.mem.map u va).map fun p => (p.2, s.cont p.1, s.dma p.1)
  pub := fun h => (s.cas h).map s.cont
  fs := fun p => if mayFs c u p then s.fs p else none
  pt := s.pt u
  used := s.used u
  rng := s.rng u
  shm := s.shm u
  acct := s.acct u

def init0 : Sys := ⟨RustAddrSpace.init, fun _ => 0, fun _ => none, fun _ => none,
  fun _ => ⟨fun _ => false, fun _ => 0, pidBase⟩, fun _ => none, fun _ => 0, fun _ => 0,
  fun _ _ => none, fun _ => ⟨0, 0, (0, 0)⟩⟩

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
    | spawn => exact ⟨hr, hcas, hdma⟩
    | kill pid bit => exact ⟨hr, hcas, hdma⟩
    | takeMail pid => exact ⟨hr, hcas, hdma⟩
    | exit pid => exact ⟨hr, hcas, hdma⟩
    | getrandom => exact ⟨hr, hcas, hdma⟩
    | reseed e => exact ⟨hr, hcas, hdma⟩
    | shmGet key => exact ⟨hr, hcas, hdma⟩
    | shmWrite key x => exact ⟨hr, hcas, hdma⟩
    | shmRead key => exact ⟨hr, hcas, hdma⟩
    | run since now k => exact ⟨hr, hcas, hdma⟩
    | cpuStat sf => exact ⟨hr, hcas, hdma⟩

theorem view_eq_of {v : Nat} {s t : Sys}
    (hmap : ∀ w, t.mem.map v w = s.mem.map v w)
    (hcd : ∀ w g b, s.mem.map v w = some (g, b) → t.cont g = s.cont g ∧ t.dma g = s.dma g)
    (hcas : t.cas = s.cas) (hpc : ∀ h g, s.cas h = some g → t.cont g = s.cont g)
    (hfs : ∀ p, mayFs c v p = true → t.fs p = s.fs p)
    (hpt : t.pt v = s.pt v) (hu : t.used v = s.used v) (hrng : t.rng v = s.rng v)
    (hshm : t.shm v = s.shm v) (hacct : t.acct v = s.acct v) : view c v t = view c v s := by
  simp only [view, View.mk.injEq]
  refine ⟨funext fun w => ?_, funext fun h => ?_, funext fun p => ?_, hpt, hu, hrng, hshm, hacct⟩
  · rw [hmap w]; cases e : s.mem.map v w with
    | none => rfl
    | some q => obtain ⟨g, b⟩ := q; obtain ⟨h1, h2⟩ := hcd w g b e; simp [h1, h2]
  · rw [hcas]; cases e : s.cas h with
    | none => rfl
    | some g => simp [hpc h g e]
  · split
    · next hp => exact hfs p hp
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
DMA state of its frames, its files, its pid namespace and mail, its shm
segments, its quota, CPU account and CSPRNG. No configuration hypothesis:
C2 is `roots_disjoint` (admitted roots) and C3 holds by construction (every
pid op runs on the caller's own namespace `s.pt u`). -/
theorem respect {s : Sys} (g : Good c s) {u v : Nat} (huv : u ≠ v)
    (o : TOp) : view c v (tstep c u o s).1 = view c v s := by
  have hvu : v ≠ u := fun h => huv h.symm
  have hmA : ∀ (m : AS) va e w, mapAt m u va e v w = m.map v w := by intros; simp [mapAt, hvu]
  have hU : ∀ {α} (f : Nat → α) x, upd f u x v = f v := by intros; simp [upd, hvu]
  have keep := fun t (h1 : ∀ w, t.mem.map v w = s.mem.map v w) (h2 : t.cont = s.cont)
      (h3 : t.dma = s.dma) (h4 : t.cas = s.cas) (h5 : t.fs = s.fs) (h6 : t.pt v = s.pt v)
      (h8 : t.used v = s.used v) (h9 : t.rng v = s.rng v) (h10 : t.shm v = s.shm v)
      (h11 : t.acct v = s.acct v) =>
    view_eq_of c (t := t) h1 (by intros; simp [h2, h3]) h4 (by intros; simp [h2])
      (by intros; simp [h5]) h6 h8 h9 h10 h11
  have cupd := fun f (i : (∀ w g' b, s.mem.map v w = some (g', b) → g' ≠ f) ∧
      (∀ h g', s.cas h = some g' → g' ≠ f)) x =>
    view_eq_of c (v := v) (s := s) (t := { s with cont := upd s.cont f x }) (fun _ => rfl)
      (fun w g' b h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩) rfl
      (fun h g' hc => by simp [upd, i.2 _ _ hc]) (fun _ _ => rfl) rfl rfl rfl rfl rfl
  have loc := fun t (h1 : t.mem = s.mem) (h2 : t.cont = s.cont) (h3 : t.dma = s.dma)
      (h4 : t.cas = s.cas) (h5 : t.fs = s.fs) (h6 : t.pt v = s.pt v)
      (h8 : t.used v = s.used v) (h9 : t.rng v = s.rng v) (h10 : t.shm v = s.shm v)
      (h11 : t.acct v = s.acct v) => keep t (by intro; rw [h1]) h2 h3 h4 h5 h6 h8 h9 h10 h11
  cases o with
  | mmap va =>
    simp only [tstep]; split
    · rfl
    · split
      · have i := dead_invisible c g (c.fresh_ok s.mem) (v := v)
        exact view_eq_of c (hmA _ _ _) (fun w g' b h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩)
          rfl (fun h g' hc => by simp [upd, i.2 _ _ hc]) (fun _ _ => rfl) rfl
          (hU _ _) rfl rfl rfl
      · rfl
  | munmap va =>
    simp only [tstep]; split
    · rfl
    · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl rfl rfl rfl rfl
    · split
      · rfl
      · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl (hU _ _) rfl rfl rfl
  | load va => simp only [tstep]; split <;> rfl
  | store va x =>
    simp only [tstep]; split
    · next f hm => exact cupd f (priv_invisible c g hm huv) x
    · rfl
  | mapCas va h =>
    simp only [tstep]; split
    · exact keep _ (hmA _ _ _) rfl rfl rfl rfl rfl rfl rfl rfl rfl
    all_goals rfl
  | fsRead p => simp only [tstep]; split <;> (try split) <;> rfl
  | fsWrite p x =>
    simp only [tstep]; split
    · next hp =>
      exact view_eq_of c (fun _ => rfl) (fun _ _ _ _ => ⟨rfl, rfl⟩) rfl (fun _ _ _ => rfl)
        (fun q hq => by
          have : q ≠ p := by rintro rfl; exact roots_disjoint c huv hp hq
          simp [this]) rfl rfl rfl rfl rfl
    · rfl
  | spawn => exact loc _ rfl rfl rfl rfl rfl (hU _ _) rfl rfl rfl rfl
  | kill pid bit => exact loc _ rfl rfl rfl rfl rfl (hU _ _) rfl rfl rfl rfl
  | takeMail pid => exact loc _ rfl rfl rfl rfl rfl (hU _ _) rfl rfl rfl rfl
  | exit pid => exact loc _ rfl rfl rfl rfl rfl (hU _ _) rfl rfl rfl rfl
  | dmaGrant d va =>
    simp only [tstep]; split
    · split
      · next f hm =>
        have i := priv_invisible c g hm huv
        split
        · exact view_eq_of c (fun _ => rfl) (fun w g' b h => ⟨rfl, by simp [upd, i.1 _ _ _ h]⟩)
            rfl (fun _ _ _ => rfl) (fun _ _ => rfl) rfl rfl rfl rfl rfl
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
            rfl (fun _ _ _ => rfl) (fun _ _ => rfl) rfl rfl rfl rfl rfl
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
  | getrandom => exact loc _ rfl rfl rfl rfl rfl rfl rfl (hU _ _) rfl rfl
  | reseed e => exact loc _ rfl rfl rfl rfl rfl rfl rfl (hU _ _) rfl rfl
  | shmGet key => exact loc _ rfl rfl rfl rfl rfl rfl (hU _ _) rfl (hU _ _) rfl
  | shmWrite key x => exact loc _ rfl rfl rfl rfl rfl rfl rfl rfl (hU _ _) rfl
  | shmRead key => rfl
  | run since now k => exact loc _ rfl rfl rfl rfl rfl rfl rfl rfl rfl (hU _ _)
  | cpuStat sf => exact loc _ rfl rfl rfl rfl rfl rfl rfl rfl rfl (hU _ _)

/-- What tenant `u` experiences: a private machine over its own view. The
composed kernel refines this per tenant (`tstep_view`), so `u`'s results and
next view are a function of its current view only. -/
def vstep (u : Nat) : TOp → View → View × Out
  | .mmap va, V =>
    match V.mem va with
    | some _ => (V, .error EEXIST)
    | none =>
      match chargeStep V.used 1 (c.qmax u) with
      | some n => ({ V with mem := upd V.mem va (some (false, 0, none)), used := n }, .ok 0)
      | none => (V, .error EDQUOT)
  | .munmap va, V =>
    match V.mem va with
    | none => (V, .error EINVAL)
    | some (true, _, _) => ({ V with mem := upd V.mem va none }, .ok 0)
    | some (false, _, some _) => (V, .error EBUSY)
    | some (false, _, none) =>
      ({ V with mem := upd V.mem va none, used := (unchargeStep V.used 1).getD V.used }, .ok 0)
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
    if mayFs c u p then
      match V.fs p with
      | some x => (V, .ok x)
      | none => (V, .error ENOENT)
    else (V, .error EACCES)
  | .fsWrite p x, V =>
    if mayFs c u p then ({ V with fs := fun q => if q = p then some x else V.fs q }, .ok 0)
    else (V, .error EACCES)
  | .spawn, V => let r := spawnL V.pt; ({ V with pt := r.1 }, r.2)
  | .kill pid bit, V => let r := killL pid bit V.pt; ({ V with pt := r.1 }, r.2)
  | .takeMail pid, V => let r := takeL pid V.pt; ({ V with pt := r.1 }, r.2)
  | .exit pid, V => let r := exitL pid V.pt; ({ V with pt := r.1 }, r.2)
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
  | .shmGet key, V =>
    let r := shmGetL (c.qmax u) V.used V.shm key; ({ V with used := r.fst.fst, shm := r.fst.snd }, r.2)
  | .shmWrite key x, V => let r := shmWriteL key x V.shm; ({ V with shm := r.1 }, r.2)
  | .shmRead key, V => (V, shmReadL key V.shm)
  | .run since now k, V => ({ V with acct := runL since now k V.acct }, .ok 0)
  | .cpuStat sf, V => let r := statL sf V.acct; ({ V with acct := r.1 }, r.2)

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
    (h4 : A.pt = B.pt) (h5 : A.used = B.used) (h6 : A.rng = B.rng) (h7 : A.shm = B.shm)
    (h8 : A.acct = B.acct) : A = B := by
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
  have loc : ∀ t : Sys, t.mem = s.mem → t.cont = s.cont → t.dma = s.dma → t.cas = s.cas →
      t.fs = s.fs → (view c u t).mem = (view c u s).mem ∧ (view c u t).pub = (view c u s).pub ∧
        (view c u t).fs = (view c u s).fs := by
    intro t h1 h2 h3 h4 h5; simp [view, h1, h2, h3, h4, h5]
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
      cases hq : chargeStep (s.used u) 1 (c.qmax u) with
      | none => rfl
      | some n =>
        refine Prod.ext (View.ext' ?_ ?_ rfl rfl (by simp [view, upd]) rfl rfl rfl) rfl
        · exact memv_upd c (by simp [mapAt, upd, hd]) (by intro w ne; simp [mapAt, ne])
            (fun w g' b _ h => ⟨by simp [upd, i.1 _ _ _ h], rfl⟩)
        · funext h; simp only [view]; cases e : s.cas h with
          | none => rfl
          | some f => simp [upd, i.2 _ _ e]
  | munmap va =>
    simp only [tstep, vstep, vm]
    cases hv : s.mem.map u va with
    | none => rfl
    | some q =>
      obtain ⟨f, b⟩ := q
      cases b with
      | true =>
        refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl rfl rfl) rfl
        exact memv_upd c (by simp [mapAt]) (by intro w ne; simp [mapAt, ne]) (fun _ _ _ _ _ => ⟨rfl, rfl⟩)
      | false =>
        cases hd : s.dma f with
        | some d => simp [hd]
        | none =>
          simp only [hd, Option.map_some]
          refine Prod.ext (View.ext' ?_ rfl rfl rfl (by simp [view, upd]) rfl rfl rfl) rfl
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
        refine Prod.ext (View.ext' ?_ (pub_keep c (priv_not_cas c g hv)) rfl rfl rfl rfl rfl rfl) rfl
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
        refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl rfl rfl) rfl
        exact memv_upd c (by simp [mapAt, hd]) (by intro w ne; simp [mapAt, ne]) (fun _ _ _ _ _ => ⟨rfl, rfl⟩)
  | fsRead p =>
    simp only [tstep, vstep]
    by_cases hp : mayFs c u p = true
    · have vf : (view c u s).fs p = s.fs p := by simp [view, hp]
      simp only [hp, if_true, vf]; cases s.fs p <;> rfl
    · simp [hp]
  | fsWrite p x =>
    simp only [tstep, vstep]
    by_cases hp : mayFs c u p = true
    · simp only [hp, if_true]
      refine Prod.ext (View.ext' rfl rfl ?_ rfl rfl rfl rfl rfl) rfl
      funext q; by_cases e : q = p
      · subst e; simp [view, hp]
      · simp [view, e]
    · simp [hp]
  | spawn =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.spawn) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 (by simp [view, upd, tstep, vstep]) rfl rfl rfl rfl) rfl
  | kill pid bit =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.kill pid bit) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 (by simp [view, upd, tstep, vstep]) rfl rfl rfl rfl) rfl
  | takeMail pid =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.takeMail pid) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 (by simp [view, upd, tstep, vstep]) rfl rfl rfl rfl) rfl
  | exit pid =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.exit pid) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 (by simp [view, upd, tstep, vstep]) rfl rfl rfl rfl) rfl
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
            refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl rfl rfl) rfl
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
              refine Prod.ext (View.ext' ?_ rfl rfl rfl rfl rfl rfl rfl) rfl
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
              refine Prod.ext (View.ext' ?_ (pub_keep c (priv_not_cas c g hv)) rfl rfl rfl rfl rfl rfl) rfl
              exact memv_upd c (by simp [hv, hd, upd]) (fun _ _ => rfl)
                (fun w g' b ne h => ⟨by simp [upd, other_va c g hv w g' b ne h], rfl⟩)
            · simp [e]
    · simp [hdu]
  | getrandom => refine Prod.ext (View.ext' rfl rfl rfl rfl rfl ?_ rfl rfl) rfl; simp [tstep, vstep, view, upd]
  | reseed e => refine Prod.ext (View.ext' rfl rfl rfl rfl rfl ?_ rfl rfl) rfl; simp [tstep, vstep, view, upd]
  | shmGet key =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.shmGet key) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 rfl (by simp [view, upd, tstep, vstep]) rfl (by simp [view, upd, tstep, vstep]) rfl) rfl
  | shmWrite key x =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.shmWrite key x) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 rfl rfl rfl (by simp [view, upd, tstep, vstep]) rfl) rfl
  | shmRead key => rfl
  | run since now k =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.run since now k) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 rfl rfl rfl rfl (by simp [view, upd, tstep, vstep])) rfl
  | cpuStat sf =>
    obtain ⟨h1, h2, h3⟩ := loc (tstep c u (.cpuStat sf) s).1 rfl rfl rfl rfl rfl
    exact Prod.ext (View.ext' h1 h2 h3 rfl rfl rfl rfl (by simp [view, upd, tstep, vstep])) rfl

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
    refine Prod.ext (View.ext' ?_ ?_ rfl rfl rfl rfl rfl rfl) rfl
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

theorem ni_gen (u : Nat) : ∀ (tr : List Op) {s1 s2 : Sys},
    Good c s1 → Good c s2 → view c u s1 = view c u s2 →
    view c u (run c tr s1) = view c u (run c (purge u tr) s2) ∧
      outs c u tr s1 = outs c u (purge u tr) s2
  | [], _, _, _, _, hv => ⟨hv, rfl⟩
  | .t v o :: tr, s1, s2, g1, g2, hv => by
    by_cases e : v = u
    · subst e
      obtain ⟨h1, h2⟩ := consistent c g1 g2 hv (.t v o) (by intro _ _ h; cases h; rfl)
      have ih := ni_gen v tr (good_step c g1 _) (good_step c g2 _) h1
      simp only [run, outs, purge, if_true]
      exact ⟨ih.1, by rw [h2, ih.2]⟩
    · have hr := respect c g1 e o
      have ih := ni_gen u tr (good_step c g1 (.t v o)) g2 (by
        show view c u (tstep c v o s1).1 = _; rw [hr]; exact hv)
      simp only [run, outs, purge, e, if_false]
      exact ih
  | .publish h x :: tr, s1, s2, g1, g2, hv => by
    obtain ⟨h1, h2⟩ := consistent c g1 g2 hv (.publish h x) (by intro _ _ h; cases h)
    have ih := ni_gen u tr (good_step c g1 _) (good_step c g2 _) h1
    simp only [run, outs, purge]
    exact ⟨ih.1, by rw [h2, ih.2]⟩

/-- **Tenant noninterference (top-level composed theorem).** Under A1 only
(`IsoCfg.fresh_ok`, allocator; C2 and C3 are discharged), for every
interleaving `tr` of all tenants' syscalls and CAS publications, tenant `u`'s
outputs and final view (memory through its own page tables with contents and
DMA state, files under its admitted root, its pid namespace and signal mail,
its shm segments, quota usage, cgroup CPU account, CSPRNG) are exactly those
of the run in which no other tenant did anything. -/
theorem noninterference (u : Nat) (tr : List Op) :
    view c u (run c tr init0) = view c u (run c (purge u tr) init0) ∧
      outs c u tr init0 = outs c u (purge u tr) init0 :=
  ni_gen c u tr (good_init c) (good_init c) rfl

/-! Per-resource corollaries (one step of tenant `u`, any other tenant `v`). -/

theorem memory_isolated {s : Sys} (g : Good c s) {u v} (huv : u ≠ v)
    (o : TOp) (va : Nat) :
    ((tstep c u o s).1.mem.map v va).map (fun p => (p.2, (tstep c u o s).1.cont p.1)) =
      (s.mem.map v va).map (fun p => (p.2, s.cont p.1)) := by
  have := congrArg (fun V => (V.mem va).map fun q => (q.1, q.2.1)) (respect c g huv o)
  simp only [view, Option.map_map] at this; exact this

theorem files_isolated {s : Sys} (g : Good c s) {u v} (huv : u ≠ v)
    (o : TOp) {p} (hp : mayFs c v p = true) : (tstep c u o s).1.fs p = s.fs p := by
  have := congrArg (fun V => V.fs p) (respect c g huv o)
  simpa [view, hp] using this

/-- **C3, discharged**: another tenant's syscall never changes `v`'s pid
namespace (liveness, mail, next visible id). -/
theorem pids_isolated {s : Sys} (g : Good c s) {u v} (huv : u ≠ v) (o : TOp) :
    (tstep c u o s).1.pt v = s.pt v := by
  have := congrArg View.pt (respect c g huv o)
  simpa [view] using this

theorem shm_isolated {s : Sys} (g : Good c s) {u v} (huv : u ≠ v) (o : TOp) :
    (tstep c u o s).1.shm v = s.shm v := by
  have := congrArg View.shm (respect c g huv o)
  simpa [view] using this

/-- cgroup v2 CPU accounting: another tenant's slices and `cpu.stat` reads never
change `v`'s bill or its last reported pair. -/
theorem cpu_isolated {s : Sys} (g : Good c s) {u v} (huv : u ≠ v) (o : TOp) :
    (tstep c u o s).1.acct v = s.acct v := by
  have := congrArg View.acct (respect c g huv o)
  simpa [view] using this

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

/-! ### Properties of the extracted ops (their Rust mutants break these) -/

theorem chargeStep_some {used n max r : Nat} (h : chargeStep used n max = some r) :
    r = used + n ∧ r ≤ max := by
  unfold chargeStep at h
  split at h
  · cases h
  · next hc =>
    cases h; simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at hc; omega

theorem chargeStep_none {used n max : Nat} (h : chargeStep used n max = none) : max < used + n := by
  unfold chargeStep at h
  split at h
  · next hc => simp only [Bool.or_eq_true, decide_eq_true_eq] at hc; omega
  · cases h

theorem unchargeStep_le {used n : Nat} : (unchargeStep used n).getD used ≤ used := by
  unfold unchargeStep; split <;> simp

theorem used_other (u v : Nat) (hvu : v ≠ u) (o : TOp) (s : Sys) :
    (tstep c u o s).1.used v = s.used v := by
  cases o <;> simp only [tstep] <;> (repeat' split) <;> simp [upd, hvu]

/-- `memory.max` holds in every reachable state (mmap and shm segments are
charged by the extracted `charge_step`). -/
def QuotaOk (s : Sys) : Prop := ∀ u, s.used u ≤ c.qmax u

theorem quota_step {s : Sys} (h : QuotaOk c s) (o : Op) : QuotaOk c (step c o s).1 := by
  intro v
  cases o with
  | publish hh x => simp only [step]; split <;> exact h v
  | t u o =>
    by_cases e : v = u
    · subst e
      cases o with
      | mmap va =>
        simp only [step, tstep]; split
        · exact h v
        · split
          · next n hn => simp only [upd, if_true]; exact (chargeStep_some hn).2
          · exact h v
      | munmap va =>
        simp only [step, tstep]; split
        · exact h v
        · exact h v
        · split
          · exact h v
          · simp only [upd, if_true]; exact Nat.le_trans unchargeStep_le (h v)
      | shmGet key =>
        simp only [step, tstep, shmGetL]; split
        · simp only [upd, if_true]; exact h v
        · split
          · next n hn => simp only [upd, if_true]; exact (chargeStep_some hn).2
          · simp only [upd, if_true]; exact h v
      | load va => simp only [step, tstep]; split <;> exact h v
      | store va x => simp only [step, tstep]; split <;> exact h v
      | mapCas va hh => simp only [step, tstep]; split <;> exact h v
      | fsRead p => simp only [step, tstep]; split <;> (try split) <;> exact h v
      | fsWrite p x => simp only [step, tstep]; split <;> exact h v
      | dmaGrant d va =>
        simp only [step, tstep]; split
        · split
          · split
            · exact h v
            · split <;> exact h v
          · exact h v
        · exact h v
      | dmaRevoke d va =>
        simp only [step, tstep]; split
        · split
          · split <;> exact h v
          · exact h v
        · exact h v
      | dmaWrite d va x =>
        simp only [step, tstep]; split
        · split
          · split <;> exact h v
          · exact h v
        · exact h v
      | _ => exact h v
    · show (tstep c u o s).1.used v ≤ c.qmax v
      rw [used_other c u v e o s]; exact h v

theorem quota_reach (tr : List Op) (u : Nat) : (run c tr init0).used u ≤ c.qmax u := by
  suffices ∀ tr s, QuotaOk c s → QuotaOk c (run c tr s) from this tr _ (fun _ => Nat.zero_le _) u
  intro tr; induction tr with
  | nil => intro s h; exact h
  | cons o tr ih => intro s h; exact ih _ (quota_step c h o)

theorem pidAlloc_some {n p n' : Nat} (h : pidAlloc n = (some p, n')) : p = n ∧ n' = n + 1 ∧ p ≤ pidLast := by
  unfold pidAlloc at h
  split at h
  · cases h
  · next hc => cases h; simp only [decide_eq_true_eq] at hc; omega

theorem pidAlloc_none {n n' : Nat} (h : pidAlloc n = (none, n')) : n' = n ∧ pidLast < n := by
  unfold pidAlloc at h
  split at h
  · next hc => cases h; simp only [decide_eq_true_eq] at hc; exact ⟨rfl, hc⟩
  · cases h

/-- No visible-pid collision: every live id is below the tenant's own counter,
which starts at `PID_BASE` and only grows. -/
def PidOk (s : Sys) : Prop := ∀ u, pidBase ≤ (s.pt u).next ∧ ∀ p, (s.pt u).alive p = true → p < (s.pt u).next

theorem spawnL_ok {P : PT} (h : pidBase ≤ P.next ∧ ∀ p, P.alive p = true → p < P.next) :
    pidBase ≤ (spawnL P).1.next ∧ ∀ p, (spawnL P).1.alive p = true → p < (spawnL P).1.next := by
  unfold spawnL
  split
  · next p n hp =>
    obtain ⟨rfl, rfl, -⟩ := pidAlloc_some hp
    refine ⟨by simp; omega, fun q hq => ?_⟩
    simp only [upd] at hq ⊢; split at hq
    · omega
    · have := h.2 q hq; omega
  · next n hp =>
    obtain ⟨rfl, -⟩ := pidAlloc_none hp
    exact h

theorem pid_step {s : Sys} (h : PidOk s) (o : Op) : PidOk (step c o s).1 := by
  intro v
  cases o with
  | publish hh x => simp only [step]; split <;> exact h v
  | t u o =>
    cases o with
    | spawn =>
      simp only [step, tstep, upd]; split
      · next e => subst e; exact spawnL_ok (h v)
      · exact h v
    | kill pid bit =>
      simp only [step, tstep, upd, killL]; split
      · next e => subst e; split <;> exact h v
      · exact h v
    | takeMail pid =>
      simp only [step, tstep, upd, takeL]; split
      · next e => subst e; exact h v
      · exact h v
    | exit pid =>
      simp only [step, tstep, upd, exitL]; split
      · next e =>
        subst e; split
        · refine ⟨(h v).1, fun q hq => ?_⟩
          simp only [upd] at hq; split at hq
          · cases hq
          · exact (h v).2 q hq
        · exact h v
      · exact h v
    | mmap va => simp only [step, tstep]; split <;> (try split) <;> exact h v
    | munmap va => simp only [step, tstep]; split <;> (try split) <;> exact h v
    | load va => simp only [step, tstep]; split <;> exact h v
    | store va x => simp only [step, tstep]; split <;> exact h v
    | mapCas va hh => simp only [step, tstep]; split <;> exact h v
    | fsRead p => simp only [step, tstep]; split <;> (try split) <;> exact h v
    | fsWrite p x => simp only [step, tstep]; split <;> exact h v
    | dmaGrant d va =>
      simp only [step, tstep]; split <;> (try split) <;> (try split) <;> (try split) <;> exact h v
    | dmaRevoke d va =>
      simp only [step, tstep]; split <;> (try split) <;> (try split) <;> exact h v
    | dmaWrite d va x =>
      simp only [step, tstep]; split <;> (try split) <;> (try split) <;> exact h v
    | _ => exact h v

/-- Every live visible pid of `u` is below `u`'s counter in every reachable
state (so `spawn` never reissues a live id), and the counter starts at
`PID_BASE`. -/
theorem pid_reach (tr : List Op) (u : Nat) :
    pidBase ≤ ((run c tr init0).pt u).next ∧
      ∀ p, ((run c tr init0).pt u).alive p = true → p < ((run c tr init0).pt u).next := by
  suffices ∀ tr s, PidOk s → PidOk (run c tr s) from
    this tr _ (fun _ => ⟨Nat.le_refl _, fun _ h => by simp [init0] at h⟩) u
  intro tr; induction tr with
  | nil => intro s h; exact h
  | cons o tr ih => intro s h; exact ih _ (pid_step c h o)

/-- `spawn` from a fresh namespace returns `PID_BASE` (the k-th one
`PID_BASE + k`, by `pidAlloc_some`), whatever other tenants did. -/
theorem spawn_first (u : Nat) (s : Sys) (h : (s.pt u).next = pidBase) :
    (tstep c u .spawn s).2 = .ok pidBase := by
  simp only [tstep, spawnL, h]
  have : pidAlloc pidBase = (some pidBase, pidBase + 1) := by
    unfold pidAlloc pidBase pidLast; simp
  rw [this]

/-- cgroup billing: a slice adds exactly `now - since` (when it does not
saturate) and never decreases the bill (extracted `cpu_acct::charge_step`). -/
theorem cpuCharge_exact {acc since now : Nat} (hs : since ≤ now)
    (hb : acc + (now - since) ≤ 18446744073709551615) : cpuCharge acc since now = acc + (now - since) := by
  unfold cpuCharge
  by_cases e : now > since
  · simp only [e, decide_true, if_true]; split
    · next hc => simp only [decide_eq_true_eq] at hc; omega
    · rfl
  · have : now = since := by omega
    subst this; simp; omega

theorem cpuCharge_mono (acc since now : Nat) (ha : acc ≤ 18446744073709551615) :
    acc ≤ cpuCharge acc since now := by
  unfold cpuCharge; split <;> (dsimp only; split <;> omega)

/-- `cpu.stat`: user and system never go backward across reads (extracted `stat_step`). -/
theorem statStep_mono (pu ps usage sys : Nat) :
    pu ≤ (statStep pu ps usage sys).1 ∧ ps ≤ (statStep pu ps usage sys).2 := by
  unfold statStep
  split
  · simp
  · simp only []
    split <;> split <;> (try split) <;> simp_all <;> omega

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
