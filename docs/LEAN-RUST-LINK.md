# Lean <-> Rust link for the side door

Connects the form-lang two-tier kernel theorems (`~/form-lang/FormLang/Tenancy*.lean`)
to `crates/kernel/src/sidedoor.rs`. Gate: `scripts/verify-lean-link.sh` (seconds, laptop-safe).

## Tool choice

* **Aeneas/Charon** (Rust MIR -> Lean): the right tool in principle, but needs a pinned
  nightly plus an OCaml build of Charon and Aeneas on every runner, extracts the whole
  module (traits, `Result`, `SandboxRng`) into a monadic encoding unrelated to form-lang's
  `Prog`/`Cost` calculus, and we would still have to prove that encoding equals the form-lang
  objects. Not installed here; too heavy for the payoff today.
* **Verus** (already pinned in `scripts/verify-verus.sh`): proves Rust in Verus's logic,
  not in Lean, so it does not produce a Lean statement the Tenancy theorems can consume.
  It duplicates Kani rather than linking.
* **Chosen: a strict purpose-built extractor** `scripts/sidedoor-lean-extract.py`. The contract
  core is a tiny first-order subset, so it is translated directly into form-lang's own
  `Iface`/`Prog`/`Cost`. Anything outside the accepted shapes aborts the extraction (fail closed).

## What is generated from Rust (mechanical)

`FormLang/RustSidedoorGen.lean`: `Cost` field order, every `price::*` constant, `R_*` rights,
errnos, `CountingMapper` charge per `Mapper` method (as interface `HalM`), `LinuxOp`,
`linux_price`, `linux_run` (counted `while` loops become `Prog.rep`), `SideCap` fields,
`SideCap::restrict`, `Kernel::check`, `Domain::may_defer`.

## What is mirrored by hand (pinned)

`drain`, `snapshot`, `restore`, `cas_map`, `unmap_deferred`, `on_enter_user`,
`on_tenant_switch`, `add_thread`. Their sources are SHA-256 pinned in
`scripts/sidedoor-lean-pins.txt`. Any edit fails the gate until someone re-reviews the
Lean mirror (`drainCost`, `snapshotCost`, `restoreOk`, `unmapDeferredFlushes`) and reruns
`--write`.

## Lean results (`FormLang/RustLink.lean`, 0 sorry, standard axioms, in `Audit.lean`)

| form-lang theorem | Rust-linked statement | linkage |
|---|---|---|
| `linux_zero_cost` | `linux_run_exact`: extracted `linux_run` costs exactly `linux_price`; `rk_linux_zero_cost` | generated code |
| `cap_tenant_scoped` | `check_sound`, `restrict_sub`, `restrict_tenant`, `rk_cap_tenant_scoped` | generated code |
| `share_public_only` | `rk_share_public_only`: cost `pi + MAP_4K` (zero-copy) | instance only; `Visibility` check not linked |
| `cross_tenant_flush_unskippable` | `rk_cross_tenant_flush_unskippable` (>= 1 flush every op), `shared_always_flushes`, `unaware_always_flushes` | generated `may_defer` + pinned mirror |
| `sidedoor_snapshot_o1` | `snapshotCost_le` (any pending count <= `SNAPSHOT_ROOT + FLUSH`), `rk_snapshot_o1` | pinned mirror |
| `restore_owner_only` | `restoreOk_owner`, `rk_restore_owner_only` | generated `check` + pinned mirror |
| `unaware_linux_only` | `rk_unaware_linux_only`, `linuxRef_cost` (unaware tenant pays `linux_price`) | generated code |
| `quota_bounds_aware` | `rk_quota_bounds_aware` | instance only; `TenantBudget` not mirrored |

Mutants in the gate (FLUSH price zeroed, munmap flush dropped from `linux_price`,
`map_4k` charged wrong, tenant test removed from `check`, `restrict` widened) each
break the drift check and the Lean proofs or extraction.

## Syscall excess lists (`RustHalLink.lean`)

At `bd0a98eb`, the `*_excess` theorems filter each handler's `sysMayCharge`
list to the counter kinds absent from `linuxMay` for the corresponding model op.
`linuxMay` collects the `halMayCharge` lists of mapper calls in `linuxRunP`.

| Handler | Model op | Exact excess list (in theorem order) |
|---|---|---|
| `sys_munmap` | `Munmap n` | `[.Cr3Switch, .PtPageAlloc, .HeapAlloc]` |
| `sys_mprotect` | `Mprotect n` | `[.Cr3Switch, .PtPageAlloc, .HeapAlloc]` |
| `sys_mmap` | `MmapPopulate n` | `[.Cr3Switch, .HeapAlloc]` |

A direct named call appears in the handler body. `sysMayCharge` also follows
calls through helpers transitively: a listed counter need not be named by the
handler itself. The extractor merges functions by name and includes references
in ghost code, so even transitive reachability in this graph does not establish
an executable path. The lists are exact differences between static lists, not
runtime prices or counts. An entry does not prove the handler incurs a charge,
and a missing entry does not prove it avoids one: a kind on both sides is
filtered out.

## Not linked (honest)

* `KParams` instance choices are ours: `pi = FLUSH`, `cShare = MAP_4K` (one page),
  `cSnap = SNAPSHOT_ROOT + FLUSH`, `out = 0`, `install` is identity (the instance models
  cost and ownership, not memory contents).
* u64 overflow is not modelled (Lean `Nat`); Kani covers bounded overflow.
* `Result`/`?` error paths of `linux_run` (alloc failure) are not extracted.
* Hand mirrors are reviewed, not proved equal to Rust; the pin only detects change.
* The Tenancy partition model (`Part`, per-tenant state) is not refined from real
  `Domain`/`Kernel` state; ownership is linked only through `check`.
* Everything inherits the CountingMapper refinement gap listed in `COST_COMPLETENESS.md`.

## Phase 2: statement-level extraction (RustLink2)

`scripts/sidedoor_ops_lean.py` translates every side-door op in `sidedoor.rs`
(`TenantBudget::charge`, `linux_run`, `drain`, `on_enter_user`, `on_tenant_switch`,
`add_thread`, `become_aware`, `snapshot`, `restore`, `cas_map`, `batch_map`,
`unmap_deferred`) statement by statement into form-lang `FormLang/RustSidedoorOps.lean`.
It runs in the monad of `FormLang/RustRuntime.lean`, which is hand-written and trusted:
`ExceptT errno (StateM W)`. That semantics has these properties:

- Effects persist across `Err`, as they do in Rust.
- u64/u32 `+` panics on overflow, which models the checked build.
- `fresh_frame` fails with `ENOMEM` when the allocator is exhausted.

The translator accepts a fixed subset of Rust and fails closed on anything else.
The SHA pins are gone (`PINS = {}`) because no fn is mirrored by hand anymore.

`FormLang/RustLink2.lean` proves these properties from the extracted code, with 0 sorry and standard axioms only:

| Theorem | Property |
|---|---|
| `linuxRunM_eff`, `linuxRunM_matches_mirror` | `linux_run` costs exactly `linuxPrice`, which is the phase-1 `linuxRun` |
| `restore_owner_only`, `restore_matches_mirror` | `restore` succeeds only with a valid right and for the token's owner |
| `casMap_acl` | the visibility ACL: only the caller's own budget, and only public or own-private blobs |
| `budgetCharge_ok`, `budgetCharge_err_unchanged`, `casMap_budget` | `used` grows by exactly n, stays ≤ max and < 2^64, and the state is unchanged on `EDQUOT` |
| `drain_ok` | cost equals `drainCost` and the deferred state is cleared |
| `unmapDeferred_defers_only_safe`, `unmapDeferred_matches_mirror` | `unmap_deferred` never defers a cross-tenant range or with unaware threads |
| `snapshot_ok` | cost equals `drainCost + SNAPSHOT_ROOT`, `root_gen+1 < 2^64`, and the token is owned by the caller |
| `mmapPopulate_alloc_fail` | an exhausted allocator makes `MAP_POPULATE` fail (it never returns Ok) |

The gate now runs 9 mutants: 7 are killed by the proofs and 2 are rejected by the extractor.

Phase 2b adds the following, all proven from the extracted code:

- `addThread_ok` / `becomeAware_ok`: the thread census and its u32 bound. They preserve the invariant `Inv`: while an unaware thread exists, no flush is pending.
- `call_total` / `drain_total` / `snapshot_total`: under explicit no-overflow bounds the ops return Ok, with no panic and no errno.
- `casMap_cost`, `rk_cShare_extracted` and `rk_cSnap_extracted`: the cost constants of the Tenancy instance `rk` are the costs of the extracted ops. `rk.lcode` is now defined as `linuxRunP`, the `M` to `Prog` embedding that `scripts/sidedoor_ops_lean.py` generates from the same Rust `linux_run` body as `linuxRunM` (`rk_lcode_extracted` is `rfl`). `linuxRunP_eq` shows it is, op by op, the phase-1 term, and `linuxRunM_embed` that the monadic op costs exactly its embedding.
- `addC_eq_release`: every Ok result of checked arithmetic equals the wrapping release result. So the Ok-run theorems also hold for release builds on the same inputs, and the `*_total` bounds characterise those inputs.

Not yet linked:
- Release builds on inputs that actually overflow are out of scope.

## Composed tenant isolation (`FormLang/RustIsolation.lean`)

The per-module facts are composed into one machine. Its state is the product of
the address space (`RustAddrSpace.AS`), frame contents, the CAS layer, the
backing store, per-tenant pid namespaces with their signal mail, the DMA
ledger, per-tenant quota usage, per-tenant writable `FLAG_SHM` segments,
per-tenant cgroup v2 CPU accounts and per-tenant CSPRNG state. Tenant
syscalls (`mmap`/`munmap`, `load`/`store`, `mapCas`, `fsRead`/`fsWrite`,
`spawn`/`kill`/`takeMail`/`exit`, `dmaGrant`/`dmaRevoke`/`dmaWrite`,
`getrandom`/`reseed`, `shmGet`/`shmWrite`/`shmRead`, `run`/`cpuStat`) and
public CAS `publish` are each guarded exactly as the Rust states.

The guards and per-tenant updates are **extracted** from the Rust bodies
(not reviewed mirrors) by `scripts/isolation_ops_lean.py` into
`RkProofs/RustIsolationGen.lean`, which `RustIsolation` runs on:

| Rust | Lean | used by |
|---|---|---|
| `quota_step::charge_step` / `uncharge_step` | `chargeStep` / `unchargeStep` | `mmap`, `munmap`, `shmGet` (`quota_reach`) |
| `mount_path::is_root` / `under_spec` (`is_under_bytes` is verified equal) | `isRoot` / `underSpec` | `fsRead`/`fsWrite` guard (`underP_eq`) |
| `tenant_roots::TenantRoots::admit` | `admitRoot` | the only way a root enters `IsoCfg.reg` (`roots_disjoint`) |
| `pid_space::PidSpace::alloc`, `PID_BASE`, `PID_LAST` | `pidAlloc`, `pidBase`, `pidLast` | `spawn` (`pid_reach`, `spawn_first`) |
| `cpu_acct::charge_step` / `stat_step` | `cpuCharge` / `statStep` | `run`, `cpuStat` (`cpuCharge_exact`, `statStep_mono`) |

The translator accepts a small fixed subset of Rust (let, if/else, early
return, boolean and comparison operators, `+`/`-`, a fixed call table,
`Some`/`None`/`Ok`/`Err`, and the one scan loop of `admit`) and fails closed
on anything else. `scripts/verify-isolation-lean.sh` checks drift, the axioms,
and 10 semantic mutants of those Rust bodies (each must break the Lean proof
or be rejected by the extractor), after an unmutated control build. The statements of those facts are
extracted into `RustGen.isolationFacts` by `scripts/verus_facts_lean.py`
(29 entries) and pinned by `isolation_facts_pinned` (`rfl`).

The extractor refuses a fact when:

* it is admitted, assumed or `external_body`;
* its Verus crate root does not include the production file;
* the file has no mutant in `verify-verus.sh`;
* for the Kani harness `sigmail::prove_take_only_own_mail`, there is no
  `scripts/kani-sigmail-mutants.sh` run. That script runs 4 mutants, all
  must be KILLED.

Results (0 sorry, standard axioms only, checked by `verify-lean-link.sh`):

| theorem | meaning |
|---|---|
| `good_step`, `reachable_mem` | composed invariant holds; every memory transition is a `RustAddrSpace.Step` (so `sep` applies) |
| `respect` | integrity: tenant u's syscall leaves tenant v's view unchanged (memory through v's own page tables with contents and DMA state, files under v's admitted root, v's pid namespace and mail, v's shm segments, v's quota, v's cgroup CPU account, v's CSPRNG) |
| `tstep_view`, `consistent` | confidentiality: u's result and next view are a function of u's view (u runs on a private machine `vstep`) |
| **`noninterference`** | for every interleaving, u's outputs and final view equal those of the trace with every other tenant purged |
| `memory_isolated`, `files_isolated`, `pids_isolated`, `shm_isolated`, `cpu_isolated`, `dma_isolated` | per-resource corollaries |
| `roots_disjoint` | C2 as a theorem: roots admitted by the extracted `admitRoot` are disjoint subtrees |
| `quota_reach`, `pid_reach`, `spawn_first` | `memory.max` holds; no live visible pid is reissued; a fresh namespace's first `spawn` is `PID_BASE` whatever other tenants did |
| `cpuCharge_exact`, `cpuCharge_mono`, `statStep_mono` | a slice bills exactly `now - since`; bills and `cpu.stat` never go backward |

### Assumptions (complete list)

The only Lean hypothesis of `noninterference` is A1. C2 and C3 used to be
hypotheses and are now discharged:

* **A1 allocator** (`IsoCfg.fresh_ok`): an allocation returns a non-live frame
  (`frame_spec::lemma_alloc`) and never fails for an in-quota request. That
  last part is a capacity assumption (not dischargeable from Verus facts: a
  global ENOMEM is a real cross-tenant channel unless memory is reserved): the sum of the tenants' `memory.max`
  plus the CAS layer fits in RAM. Without it, ENOMEM is a resource channel.
* **C2 roots (discharged)**: `IsoCfg.reg` must satisfy `Admitted`, i.e. be
  built by the extracted `tenant_roots::TenantRoots::admit`, and
  `roots_disjoint` proves that no path lies under two tenants' roots. The
  kernel enforces this at mount time: `ArenaTable::create_rooted` admits a
  tenant's workspace root first and refuses `/`, unnormalized paths, a second
  root, and any root under or covering another tenant's root (`EINVAL` /
  `EBUSY`, Verus `TenantRoots::wf`, 5 mutants in `verify-verus.sh`).
* **C3 pids (discharged)**: pids live in the caller's own namespace
  (`Sys.pt u`). `spawn` allocates from that namespace with the extracted
  `PidSpace::alloc`, and `kill`/`takeMail`/`exit` name a pid only in the
  caller's namespace. In Rust the control-plane `ProcessTable` hands out
  tenant-visible ids (`ProcessEntry::vpid`, `cgroup.procs`, fork replies) from
  a per-tenant `PidSpace`, reset only when the tenant holds no entry. Its
  global `next_pid` is a host handle that is never shown to a tenant. Linux-ABI
  sessions already use the session-local `PidSpace` (`tasks.rs`).

These hardware refinement assumptions justify the abstract semantics. They
are not Lean hypotheses:

* **H1 MMU**: the `pt_core` walk.
* **H2 TLB**: flush and ack semantics, together with `tlb_ack`, `pcid_reuse`
  and `quiescent`.
* **H3 SMT**: siblings are the only microarchitectural sharers, together
  with `coresched`.
* **H4 KPTI**: the `kpti_plan` spans.
* **H5 IOMMU**: the IOMMU tables equal the ledger
  (`iommu_spec::lemma_dma_only_granted`).
* **H6 entropy**: reseed input stays with the tenant that reseeds.

### Known gaps (honest)

* **Pid channel (fixed)**: the Linux-ABI path moved to the session-local
  `PidSpace` earlier. The control-plane `ProcessTable` still numbered every
  tenant's processes from one `next_pid`, so `cgroup.procs` and the fork
  reply showed a tenant the other tenants' fork rate. It now shows only the
  per-tenant `vpid` (`proc::tests::visible_pids_independent_of_peer_activity`).
* The `sigmail` Kani harnesses cover two fixed pids: two signal posts with a
  symbolic peer mask, and a take from a concrete three-wake queue. Kani
  substitutes a Vec-backed signal map. Mixed traces and correctness of the
  standard BTreeMap are not established by these harnesses.
* The machine's guards and per-tenant updates are extracted (above). The
  composition itself is still hand-written: which state component an op
  touches (`tstep`'s record updates), the DMA and page-table cases (those rest
  on the pinned Verus facts and `RustAddrSpace.Step`), and the claim that the
  syscall layer calls these helpers. `ProcessTable` and `TenantRoots` are
  linked by host tests, not by extraction of their callers.
* `FLAG_SHM` is modelled as a per-tenant writable segment table charged to
  `memory.max`, not as aliased frames in `RustAddrSpace.AS`. Sharing among one
  tenant's own mappings is invisible at tenant granularity. Sharing a
  writable segment across tenants is not modelled because the kernel does not
  offer it.
* cgroup CPU accounting is modelled per tenant (`run` slices are the tenant's
  own, charged by `cpu_acct::charge_step`, read through `stat_step`). The
  wall-clock interleaving of slices is a timing channel and is not covered,
  like other timing and cache channels beyond H3. The CAS layer is public by
  design.
* While wiring this, `verify-lean-link.sh` had drifted on main:
  * uaccess now re-exports pt_core's range gate, and the copy goes through a
    closure. The extractor and the uaccess mutants were retargeted.
  * `switch_pml4`'s extracted may-set now includes local TLB flushes. The
    PCID path reaches `tlb::exec`, so `RustHalLink.switchRoot_only_cr3` was
    restated.

### When the hosted build cannot fetch `form-lang`

At `e2d38b65`, `lean-proofs` run `48436010807` stopped in `lake build`
while Git requested credentials. The axiom audit, Rust link, vDSO and BIOS
steps did not run. Record this as **dependency unavailable**, not a failed
theorem or a green proof run. The separate offline regression job does not
substitute for those steps.

For a retry, use the exact `rev` in `proofs/lean/lake-manifest.json` (at
that revision: `58115ce8d67c17b3428b8b5e21242b5830a50daf`). Do not update
the lockfile just to make CI pass. Before granting access, review both the
`pull_request` trigger and the `proofs/lean/.lake` cache in
`.github/workflows/lean.yml`: keep private dependency source and credentials
out of caches and jobs accessible to untrusted changes. An authorized runner
with a clean checkout and an approved source for the pinned dependency can
then run the workflow from a cold cache. Record the candidate SHA, dependency
SHA and verdict of each named step; a local cached replay is separate evidence.
