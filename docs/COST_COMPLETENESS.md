# Cost completeness: kernel side

The abstract theorem (worker tigress, `~/form-lang`, Lean) says, roughly:
an interface is **cost-complete** if every knob the machine has is either
priced into the interface or exposed, and then an optimal program at the
interface is optimal on the machine (`Tradeoff.lean`: `store_complete`,
`hidden_not_complete`, `price_of_hiding`; `Boundary.lean`: `fused_exact`,
`crossing_exact`). Security must not depend on cost (`Security.lean`:
`post_indep_cost`, `TenantBound`, `tenantBound_isolated`).

This file states the hypotheses that theorem needs from this kernel, under
the names agreed with tigress, and says for each one what is proved, what is
tested, and what is **not** proved. "Proved" means a Kani harness over
production code in this repo; nothing here is proved in Lean.

## Interface design: Linux front door, side door for aware programs

* **Front door (Linux ABI).** Unchanged Linux x86_64 semantics. A Linux-only
  ("unaware") program pays the HAL price list (below) and nothing it can
  observe differs from Linux. In particular every TLB invalidation a Linux
  syscall implies is complete before the syscall returns.
* **Side door** (`crates/kernel/src/sidedoor.rs`). Exposes the knobs Linux
  hides, for threads that opted in ("aware"):
  | op | right | cost contract |
  |---|---|---|
  | `snapshot` | `R_SNAPSHOT` | <= 1 root switch + 1 drain flush, independent of workspace size |
  | `restore` / fork | `R_RESTORE` | same bound; owner tenant only; CSPRNG reseeded |
  | `cas_map` | `R_CAS_MAP` | `n * MAP_4K`, 0 bytes copied, read-only; public or own content only; `n` charged to the tenant budget |
  | `batch_map` | `R_BATCH_MAP` | exactly `n * (FRESH_FRAME + MAP_4K)`, no glue |
  | `unmap_deferred` | `R_DEFER_FLUSH` | `n * UNMAP_4K` and 0 flushes when deferral is legal, else Linux path (1 flush) |
* **Capabilities.** `SideCap { tenant, rights, mint_no }` with private fields;
  only `Kernel::mint` (control plane) constructs one, `restrict` only drops
  rights, `revoke_all` kills every earlier cap. Every op calls
  `Kernel::check(cap, owner_of_object, right)` first and a refused op
  touches nothing (proved: cost `ZERO`, state unchanged).
* **Speculation barrier (TenancySpec).** `Kernel::check` returns
  `hal::nospec::Fenced` on grant, a token only `hal::nospec::barrier`
  (`lfence`) constructs, and every op starts with `self.check(cap, ..)?`,
  so no op body runs speculatively past a refused check (test
  `every_op_fences_after_its_check`, source-scans the five ops). User
  indices are clamped with `hal::nospec::index_nospec` (Linux
  `array_index_nospec`; Kani `index_nospec_in_bounds`, mutant-checked).
  The `MADV_POPULATE_*` entry fences after its VMA bounds/permission check.
  Policy (TenancySpecMit): mask user indices into the caller's region
  (+1 instruction, proven NI-sufficient); `lfence` only where there is no
  index to mask. Today both fenced checks are of that kind (capability
  compare; VMA search by address, no user-indexed array), so no masked
  site exists yet; new user-indexed side-door tables must use
  `index_nospec`.
* **Deferred flush scope.** Deferral is legal only when the `mm` has no
  unaware thread (`Domain::may_defer`) and the pages are not mappable by
  another tenant. Pending flushes are drained by: an unaware thread entering
  user mode (`on_enter_user`), an unaware thread joining the mm
  (`add_thread`), the CPU switching tenant (`on_tenant_switch`), and
  snapshot/restore.
* **Userspace entry.** No new syscall numbers. Each side-door op maps to
  existing Linux ABI where Linux has a faithful equivalent, else to the one
  reserved range: `ioctl`s `'R''K'+op` (`0x524b_00xx`) on `/proc/rk/snapshot`.

  | Side-door op | Userspace entry | Errnos | Test |
  |---|---|---|---|
  | `batch_map` | `madvise(MADV_POPULATE_READ/WRITE)` | Linux-exact (see Unproven 2) | `syscall_accept.c`, host `madvise_populate_errnos_match_linux` |
  | `snapshot` / `restore` | `RK_SNAP_FREEZE` / `RK_SNAP_THAW` (+ ROLLBACK, DROP, EXPORT, IMPORT) | unknown id `ENOENT`; another owner's `EPERM`; unknown op `ENOTTY` (Linux convention for an unimplemented ioctl); non-control fd `ENOTTY` | `syscall_accept.c` `snapshot_accept`, `run-qemu-snap.sh` |
  | `cas_map` | `mmap(PROT_READ, MAP_PRIVATE)` of a file: `map_shared_file_page` maps the shared cross-tenant page-cache frame read-only, zero copy | Linux `mmap` errnos | existing mmap tests; visibility is the VFS (a tenant reaches only blobs in its mount tree) |
  | `unmap_deferred` | **not exposed.** Linux `munmap` must flush before return, and no Linux interface lets a thread opt out. A future `RK_` op would need real `Domain` awareness + drain hooks in the scheduler; until then the kernel always takes the Linux path, which `unaware_linux_only` shows is the legal degenerate case | n/a | n/a |


## HAL price list

`sidedoor::price`, each constant tied to a proved HAL row
(`docs/PROOF-COVERAGE.md`, "Performance (cost contract)"):

| constant | value (reads, writes, allocs, flushes, bytes, zeroed) | source |
|---|---|---|
| `MAP_4K` | 4, 4, 3, 0, 0, 3 (upper bound) | H1 `cost_map_4k_exact` |
| `REMAP_4K` | 4, 1, 0, 0, 0, 0 | H2 `cost_remap_populated_is_one_write` |
| `UNMAP_4K` | 4, 1, 0, 0, 0, 0 | H3 `cost_unmap_4k_exact` |
| `PROTECT_4K` | 4, 1, 0, 0, 0, 0 | H5 `cost_protect_page_one_walk` |
| `FRESH_FRAME` | 0, 0, 1, 0, 0, 1 | H6 `cost_fresh_frame_zeroed_exactly_once` |
| `COPY_BYTE` | 0, 0, 0, 0, 1, 0 | H7 `cost_usercopy_linear_and_single_copy` |
| `FLUSH` | one shootdown round | not proved (TLB row H8 is OPEN) |
| `SNAPSHOT_ROOT` | 0, 1, 0, 1, 0, 0 | Lean `Snapshot.lean` machine model; kernel side not proved |

## Claims

Status: PROVED (Kani, production code of this module), TESTED (host unit
test or runtime gate), OPEN.

| Lean name | kernel statement | evidence | status |
|---|---|---|---|
| `linux_zero_cost` | each Linux op (`mmap` populate, `munmap`, `mprotect`, `read`/`write`) costs exactly `linux_price(op)`, a sum of HAL list prices with no glue term, and munmap/mprotect flush before return | Kani `sidedoor::proofs::linux_zero_cost`; test `linux_ops_pay_exactly_list_price` | PROVED for the `sidedoor::linux_run` plan. Real syscalls: runtime per-syscall counters and budget gate `hal::cost` + `scripts/cost-budget.sh` (e0db934, other worker) bound them from above on LTP; `docs/EFFICIENCY.md` lists measured excess. **The real `linux_abi` mm paths are not proved to equal `linux_run`.** |
| `sidedoor_snapshot_O1` | snapshot and restore each cost <= `SNAPSHOT_ROOT + FLUSH` for any pending count | Kani `sidedoor_snapshot_o1`; test `snapshot_constant_cost_and_owner_only_restore_reseeds` | PROVED in the model. The production memory fork (`docs/FORK-COW-DESIGN.md`) is O(mapped pages), not O(1); only the VFS half (`CowVfs::snapshot`, an `Arc` layer push) is O(1) |
| `sidedoor_cas_map_zero_copy` | successful CAS map: 0 bytes copied, read-only, cost exactly `n * MAP_4K` | Kani `share_public_only`; test `cas_private_blobs_never_cross_tenants_and_map_is_zero_copy` | PROVED (model) |
| `sidedoor_batch_map_exact` | authorized batch costs exactly the Linux price; refused costs 0 | Kani `sidedoor_batch_map_exact` | PROVED (model). Saving vs Linux is the per-syscall entry/exit glue, which this cost vector does not price |
| `sidedoor_flush_scoped` | a legal deferral issues 0 flushes; deferral only when every thread of the mm is aware | Kani `unaware_linux_only` (case 0) | PROVED (model) |
| `cap_tenant_scoped` | `check(cap, u, r)` ok => `u == cap.tenant` and cap holds `r`; `restrict` never adds rights or changes tenant; revocation total | Kani `cap_tenant_scoped`; test `caps_are_tenant_scoped_and_revocable` | PROVED. Unforgeability rests on Rust privacy (no `unsafe` in `kernel`), not on a proof |
| `share_public_only` | a successful map is of `Public` or own `Private` content; refused maps spend nothing | Kani `share_public_only` | PROVED (model). Production: `cas::SharedCasCache` keys blobs by (digest, `cas_acl::Slot`); a tenant probes only the public slot and its own (Verus `cas_acl`, `lemma_noninterference`), so other tenants' private blobs are indistinguishable from absent on both intern and get. Tests `private_blobs_never_reach_other_tenants`, `private_interns_are_unobservable_across_tenants` |
| `cross_tenant_flush_unskippable` | unmapping cross-tenant-shared pages always flushes before return; a tenant switch always drains | Kani `cross_tenant_flush_unskippable` | PROVED (model). Real switch path: KPTI/PCID retention model checks (`crates/modelcheck`, Shuttle) are separate |
| `fork_reseeds` | the generator returned by restore/fork has `fork_epoch = frozen + 1` | Kani `sidedoor_snapshot_o1`; existing `proofs::prove_fork_rng_reseed_advances_epoch_and_diverges` | PROVED |
| `restore_owner_only` | restore succeeds only with a cap of the snapshot's owner into the owner's domain | Kani `sidedoor_snapshot_o1` | PROVED for the side door and for `snapshot::thaw`: it takes a `Requester`, and a tenant may thaw only its own snapshot into itself (else EPERM). Kani `snapshot::owner_proofs::restore_owner_only_thaw`; test `freeze_and_fork_thaw_resyncs_clock_isolates_vfs_and_reseeds_rng` asserts the three rejections |
| `unaware_linux_only` | inductive invariant `unaware_threads > 0 => pending == 0` across every side-door and scheduler step; an unaware thread entering user mode sees `pending == 0` | Kani `unaware_linux_only`; test `deferred_flush_never_reaches_unaware_threads` | PROVED (model, one step from any invariant state, which is the inductive step) |
| `quota_bounds_aware` | over any sequence of CAS maps the pins forced on the shared cache equal the tenant budget's `used` and never exceed `max` | Kani `quota_bounds_aware` (4 steps), `share_public_only` | PROVED for CAS pins (bounded sequence). Other interference (cache/memory bandwidth, IPIs to shared CPUs) is not budgeted; core scheduling (`P1.4`) is the mitigation, not a bound |

Run: `justrust test -p kernel --lib sidedoor` (host) and
`justrust verify -p kernel --lib -Z stubbing --harness sidedoor::` (Kani on
justrust hosted, or `scripts/cloud-qemu.sh --mem64 scripts/kani-harness.sh
kernel ...`).

## Unproven (honest list)

1. **Refinement gap (narrowed).** The side-door proofs are generic over
   `Mapper`; `sidedoor_hal::HalMapper` is the production instance (one HAL
   call per model call). The boot check `sidedoor_hal::boot_selftest`
   (QEMU, and bare metal through the same boot path) measures `hal::cost`
   counters per op and requires: populate n = n data frames + <= 3n table
   frames, each zeroed exactly once, 0 flushes; munmap/mprotect n = exactly
   one root shootdown for n = 1 and 16; deferred unmap = 0 flushes, leaves
   absent, one flush at drain. PTE read/write counts are not observable at
   runtime and rest on H1-H5. Deferral is sound by HAL Kani
   `stale_leaf_never_reclaimed_early` (a cleared leaf's frame is reclaimed
   only after an acknowledged shootdown of its root that began after the
   clear; mutant-checked). Still open: `FLUSH` itself (H8) and that real
   Linux syscalls refine `linux_run`. Found by the check and fixed: page
   table pages and new user PML4s were zeroed twice (`alloc_table`,
   `create_user_pml4`).
2. **Partly reachable from userspace.** `batch_map` is reachable through
   plain Linux ABI: `madvise(MADV_POPULATE_READ|WRITE)` (Linux 5.14)
   prefaults a range in one syscall, errno-exact (hole `ENOMEM`,
   `PROT_NONE` / write-to-RO `EINVAL`, would-`SIGBUS` `EFAULT`, memcg
   `ENOMEM`; checked natively on Linux 7.2 and by host test
   `madvise_populate_errnos_match_linux` + `syscall_accept.c` in QEMU).
   No new syscall number, so aware programs stay Linux-portable.
   snapshot/restore use the `/proc/rk/snapshot` ioctls and cas_map is
   read-only file `mmap` (table above). `unmap_deferred` is not exposed:
   production munmap always flushes before return.
3. **O(1) fork of memory** is not implemented; fork is COW O(mapped pages).
4. *(closed)* CAS visibility labels are stored on real blobs (`cas::Acl`).
5. *(closed)* `snapshot::thaw` enforces the owner via `Requester`.
6. **Interference** beyond CAS pins (shared LLC, DRAM bandwidth, IPIs) is not
   bounded; `TenantBound` holds only for the counted resource.
7. **Linux-visible equivalence** is argued per hook (flush drained before any
   unaware observer), not proved against a Linux TLB semantics model.
8. **CSPRNG**: `SnapToken` holds a `FrozenRng` (no output until a
   reseeding `thaw`); `SandboxRng` is not `Clone` (12abb5a), so the side
   door cannot hand out a replayed stream by construction.

## Lean name map (form-lang c347d11)

| Lean | kernel |
|---|---|
| `linux_zero_cost`, `cap_tenant_scoped`, `share_public_only`, `cross_tenant_flush_unskippable`, `unaware_linux_only`, `quota_bounds_aware` | same-named Kani harnesses |
| `Isa.sidedoor_snapshot_o1` | `sidedoor_snapshot_o1` |
| `KParams.fork_reseeds`, `KParams.restore_owner_only` | covered by `sidedoor_snapshot_o1` (side door) and `snapshot::owner_proofs::restore_owner_only_thaw` (production thaw) |
| `Isa.sidedoor_flush_scoped` | `unaware_linux_only` (case 0) plus the boot check's deferred-unmap row |
| (not modeled in Lean) | `sidedoor_batch_map_exact`, `cas_map_zero_copy` |

Lean's cost vector is ISA-level (instr, lines, loads, ptWrites, flush); the
kernel's is HAL-level (reads, writes, allocs, flushes, bytes, zeroed). The
link is the HAL price list above, not a field-for-field equality.

## Lean link

`docs/LEAN-RUST-LINK.md`: parts of this module are extracted to Lean and the Tenancy
theorems are instantiated with them (`~/form-lang/FormLang/RustLink.lean`). Gate:
`scripts/verify-lean-link.sh`.
