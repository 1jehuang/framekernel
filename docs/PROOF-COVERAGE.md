# Proof coverage

Safety proofs are inventoried by `scripts/verify-unsafe.sh` and
`docs/P0-VERIFICATION.md`. This file tracks the **performance** obligations:
"no avoidable work", stated as cost contracts on production code.

Kani runs on the cloud runner only:
`RK_IMAGE=rk-kani KANI_JOBS=1 scripts/cloud-qemu.sh --mem64 scripts/kani-harness.sh hal <harness...>`.

## Performance (cost contract)

### Model

Each HAL primitive is charged in a **ghost cost counter** of the hardware
effects that dominate its cost:

| Effect | Counter | Where counted |
|---|---|---|
| page-table entry load | `reads` | `Costed: TableMemory` (paging_cost_proofs.rs) |
| page-table entry store | `writes` | same |
| page-table frame allocation (+ its 4 KiB zero) | `allocs` | same |
| 4 KiB frame scrub (memset) | scrub calls | `mm::scrub_before_exposure` closure |
| user permission walk / byte copy (`rep movsb`) | walks / copies | `uaccess::copy_checked` closures |
| TLB invalidate op | `FlushOp` count | `tlb::plan_*` return values |
| IPI | targets of a shootdown | `tlb` rootset (TLA+ model, see (c)) |

Status: **PROVED** = harness passes on the listed rev with the listed
bounds; **FIXED** = harness found avoidable work, code changed, harness now
passes; **OPEN** = not yet proved (gap stated).

### (1) HAL primitives

| # | Guarantee | Harness | Rev | Bounds | Status |
|---|---|---|---|---|---|
| H1 | `map_4k`: reads <= 4, writes <= 4, allocs <= 3; on success allocs == exactly the number of missing levels and reads == 4 | `paging::paging_cost_proofs::cost_map_4k_exact` | 6a9927b | any va/frame/flags, 6-frame table pool, nondet OOM | PROVED |
| H2 | remap of a populated page: exactly 4 reads, 1 write, 0 allocs | `cost_remap_populated_is_one_write` | 6a9927b | same | PROVED |
| H3 | `unmap_4k`: 0 allocs, reads <= 4, writes == 1 iff a leaf was removed (0 on miss) | `cost_unmap_4k_exact` | 6a9927b | same | PROVED |
| H4 | `lookup`/`translate`: reads <= 4, no writes, no allocs | `cost_lookup_read_only` | 6a9927b | same | PROVED |
| H5 | `protect_page` (per page of mprotect/`protect_range`): one walk (reads <= 4), 0 allocs, 0 writes on miss, exactly 1 write when ancestors already carry U | `cost_protect_page_one_walk` | 6a9927b | same | FIXED: was unmap + remap (8 reads, 2 writes per page); now rewrites the leaf in place. Existing safety harnesses `prove_protect_keeps_shm_leaf_shared`, `prove_protect_range_never_makes_shared_leaf_writable`, `prove_user_none_round_trip` re-run green |
| H6 | fresh frame zeroed exactly once: `alloc_frame`/`alloc_frame_charged`/`alloc_contiguous` scrub each issued frame exactly once, in order; failure scrubs nothing | `cost_fresh_frame_zeroed_exactly_once` (production `FrameAllocator::alloc_contiguous` + `scrub_before_exposure`) | 231899b | count 0..3, 3-frame region | FIXED: 17 callers re-zeroed already-zeroed frames (ELF segments, user stack, interp, brk, anon fault, file fault past EOF, MAP_SHARED anon fault, fork table/leaf alloc, KPTI template, PageBuf, NVMe/ENA/e1000/IOMMU DMA). Regression gate `scripts/check-no-double-zero.py` |
| H7 | usercopy: empty copy does no work; otherwise permission walks <= `len/4096 + 2` (each <= 4 reads, `prove_permission_walk_matches_four_level_contract`) and the byte copy runs at most once (each user byte crosses once per call); denied spans never copy | `uaccess::proofs::cost_usercopy_linear_and_single_copy` | 231899b | len <= 8193, any addr, nondet permissions | PROVED |
| H8 | TLB planners: every `plan_*` emits one op; the local flush runs at most one `invlpg` per page, never the same op twice | `tlb` `cost_tlb_local_flush_one_op_per_page` (production `plan_local`) | 66a4184 | any caps/PCID/va | FIXED+PROVED: `plan_local` dedups the PCIDE=0 double `invlpg` |
| H9 | `switch_pml4`: one CR3 write, NOFLUSH (no flush) exactly when the root is PCID-tagged; never PCID/NOFLUSH bits without PCIDE | `cost_switch_pml4_one_cr3_no_flush_when_tagged` (production `pcid::switch_cr3`, the single value `switch_pml4` writes) | HEAD | any phys, lookup, PCIDE | PROVED, mutant-checked (dropping the `p <= MAX_KPCID` guard fails) |
| H10 | IPI count of `flush_page*` == number of CPUs that may cache the root | - | - | - | OPEN, see (c) |

### (2) Kernel guarantees

| # | Guarantee | Harness | Rev | Bounds | Status |
|---|---|---|---|---|---|
| K-a | proportional cost: read/write/open/stat/mmap cost linear in request size, independent of open fds, tenants, workspace size | `ownership` `prove_fd_alloc_lowest_free_from_hint` (production `first_free_from`, `FdTable::alloc`) | HEAD | 5 slots, any occupancy/hint | PARTIAL, FIXED: fd allocation (open/dup/socket/pipe) scanned from fd 0 every call, O(open fds); now scans from a maintained low-water hint (every slot below it occupied), proved to return the POSIX lowest free fd while examining only `fd - hint + 1` slots (ghost-counted; mutant that scans from 0 fails). Still OPEN: dentry/path lookup O(path) and stat/mmap harnesses; hint maintenance in `take`/`alloc` is unit-tested, not proved |
| K-b1 | each user byte copied at most once per call | H7 (HAL half) | | | PARTIAL: HAL proved; per-syscall composition (no bounce buffers) OPEN. Note: `copy_to_user` walks each page twice (CoW pre-break walk + permission walk), linear but 2x |
| K-b2 | each fresh frame zeroed exactly once | H6 + `check-no-double-zero.py` | | | PROVED (HAL) + gated (callers) |
| K-b3 | snapshot freeze/fork/rollback O(1) in data size | - | - | - | OPEN |
| K-c | IPIs only to CPUs that may hold the stale translation, with safety | TLA+ rootset/PCID model (humpback, koala, scorpion) | 5ae0d19 | - | OPEN: root scoping is disabled (`ROOT_SCOPE=false`, 5ae0d19), so shootdowns currently target every user CPU. Needs the TLA+ model + refinement to the `tlb` code before re-enabling |
| K-d | idle tenant causes no periodic kernel work | `trap` `cost_idle_ap_takes_no_ticks` (production `ap_tick_plan`) | HEAD | 6-step dispatch sequences | PARTIAL, FIXED (APs): a parked AP now masks its LAPIC tick (`set_ap_preempt_tick(.., false)` in `ap_dispatch`), re-armed only before Ring 3; LAPIC writes == run/park transitions, zero idle ticks; mutant-checked; QEMU boot green. OPEN: the BSP still ticks periodically while idle because its idle loop HLTs through ticks to meet sleep deadlines; needs calibrated one-shot/TSC-deadline arming to the next deadline |
| K-e | work one tenant triggers is charged to it and bounded | Verus in place `frame_charge::{admit, release}` (the only `charged_frames` arithmetic of `alloc_charged`/`try_dealloc_frame`), `lemma_history_bounded` (any history, usage <= memory.max); `scripts/check-frame-mints.sh` closed registry of uncharged HAL sources + every tenant paging site charged | 2 Verus mutants; gate must-fail checked | (K-e lane) | **PARTIAL: frames PROVED, IPIs OPEN.** Fixed: user page-table frames (`TenantTables::alloc_table`, all map/move paths), user PML4, KPTI shadow and fork table frames were uncharged, now `alloc_frame_charged`. Trusted: charge bitmap/counter coupling (Kani `mm_proofs`), registry reasons (device/boot frames; tmpfs pages bounded by VFS `max_bytes`, not memcg). IPIs/TLB shootdowns not charged |

## Safety and isolation (raccoon, verus-proofs lane)

Safety status of every `unsafe` HAL module and every AGENTS.md isolation invariant.
"Proved" means a checker ran on **production code** (no copies) with the bounds
stated. "Partial" means a real proof exists, but part of the invariant is
outside it. "Unproved" means only tests or audit.

Gates: `scripts/verify-unsafe.sh` (Kani, every unsafe module is tagged
`@proves_module` or listed in `scripts/unsafe-proof-ledger.txt`) and
`scripts/verify-verus.sh` (Verus, plus mutants that must fail). Run both on the
cloud runner (`scripts/cloud-qemu.sh --mem64`, `RK_IMAGE=rk-kani` for Kani).

### Scorecard (raccoon, 2026-12-04)

Strict classes. **PROVED**: Verus, unbounded, on production code, covering the
whole invariant as stated (only hardware and `SpinLock` exclusivity trusted).
**PARTIAL**: a real proof exists but is bounded (Kani/Loom/Shuttle), model-only,
or covers only part of the code path. **UNPROVED**: tests or audit only.

| Row | Class | Proof | Owner |
| --- | --- | --- | --- |
| VFS root containment (pathwalk) | PROVED | Verus `pathwalk` (a14477e), any length/symlink depth | wyvern |
| Snapshot decode reader | PROVED | Verus `snapshot_reader` (3257b9e) any input length + `records` loop composition (5ecd4a7, 1 mutant); per-record steps Kani | snapshot |
| CAS dedup never aliases distinct bytes (cross-tenant) | PROVED (admission) | Verus `cas_admit` in place: `same_bytes` exact, `admit` Hit only onto identical stored bytes for ANY digest function; any-length histories keep stored bytes immutable, total <= budget, returned handle == input (3 mutants). FIXED: legacy CasDigest was trivially collidable (pinned 64-byte collision test) and intern, `vfs::diff_since` and image body dedup trusted it; now SHA-256 + byte compare at all sites | vfs-semantics |
| CowVfs vs POSIX model | UNPROVED (tested) | Randomized refinement test `vfs_refine` (200 seeds x 600 ops incl. snapshot/rollback/fork/rename/link): errno, kinds, bytes, hardlink identity. FIXED: create under missing/non-dir parent, ENOTDIR on unlink/rmdir/link. Shared-page read-only is type-level (`Arc<[u8]>`), not proved | vfs-semantics |
| Snapshot image import (hostile) | UNPROVED (fuzzed) | `fuzz_import_blob_parsers_never_panic` (20k inputs over regs/objects/orphan/shm/zombie parsers); reader layer is the Verus row above | vfs-semantics |
| AF_UNIX abstract keys per namespace | PROVED | Verus `unix_keys` (30eb6b7) | net |
| Cross-tenant pid reach | PROVED | Verus `reach.rs` (f3ceb1a, 2 mutants) + `verify-pid-reach.py` every-path lint (38 syscalls, 7 mutants) in the verify-verus gate | calf |
| Mount-namespace composition of root containment | PARTIAL | Verus `mount_path` in place (5fe7dfb, 2 mutants): production `is_under_bytes`/`is_normalized_bytes` exact for any length, `lemma_resolve_contained` (normalized ns path under a target maps under the mount `source`). Bounded residue: `strip`/`join_under` String glue (Kani `prove_join_stays_under_source`, `prove_wired_walk_contained` unwind 14); every `source` normalized by construction + tests | wyvern |
| TLB rootset / PCID | PARTIAL | Verus `rootset_plan` in place + Kani + Loom; PCID reuse candidate held | raccoon |
| TLB shootdown ack | PROVED (protocol, any CPU count) | Verus `tlb_ack` (a5f2d98): `lemma_trace_acked_implies_flushed`, any N CPUs, any interleaving, nested/concurrent responders: once no CPU `blocks` g, every target fully flushed after g was published; production `all_acked`/`respond` call the proved `blocks`/`after_publish`; 3 mutants. Orderings: Loom (b8618dc). Trusted: IPI delivery, `flush_all` invalidates every PCID (hardware) | raccoon, vole |
| uaccess | PROVED (logic) | Verus `pt_core` (b8cbc17, any address/length): `is_valid_user_range`, `validate_copy_span` (Ok iff range valid and every page accepted, else EFAULT), `fault::recovery_target` exact (only kernel-mode copy-site faults recover) + Kani. `rep movsb` asm itself trusted | wyvern |
| Paging walk/map/unmap | PROVED (logic) | Verus `pt_core` (b8cbc17, unbounded table memory): `map_4k_in`/`unmap_4k_entry_in`/`walk_to_l1`/`leaf_entry_in` exact effect, W^X refused, FLAG_USER only on user ranges, cross-root non-interference; 6 mutants killed. Kani harnesses kept. Hardware MMU/TLB trusted | wyvern |
| shm zap coverage (every mapper: cur, parked, running on another CPU) | UNPROVED | Fixed in af1caf2 (`Sched::running_mm`: zap also reaches mappers current on another CPU); QEMU `snap_xboot` `running_mapper_sees_write` (fails 3/3 without the fix). No proof on main yet (model in progress, wolf) | wolf |
| FA-1 no double alloc/free | PROVED (logic) | Verus in place: bitmap+stack, and `frame_bump::{carve, extend_down, coalesce}` (bump path + stack-full coalescing, any region/history, 4 mutants killed). `SpinLock` exclusivity and the caller-side `below`/aligned preconditions in `mm.rs` (not Verus-checked) assumed | macaque |
| FA-2 zero before exposure | PROVED (logic) | Verus in place `frame_scrub::scrub_span` (body of `mm::scrub_before_exposure`, any count: every issued frame zeroed, exactly `count` scrubs, nothing else touched; 2 mutants killed) + gate in `check-frame-mints.sh`: every `FRAME_ALLOC` issue outside boot `init` returns through it. Trusted: `zero_frame` memset meets the `Scrubber` contract | macaque |
| FA-3 free only after unmap + TLB ack | PROVED (logic) | in place (`tlb_retire`, all release sites, 7df6223); ack truth: `tlb_ack` theorem on production `all_acked` (a5f2d98, 36c51b5), the only true-return of `shootdown` besides no-remote-target; trusted: IPI delivery, `flush_all` hardware | macaque, vole, dromedary |
| FA-4 SharedFrame refcount | PROVED (logic) | Verus `step` + `RefTable` (find/register/apply/remove_slot) in place (6a464fa, restored b6b9d89) | dromedary |
| IO-1 IOMMU fail-closed | PARTIAL | Verus `iommu_plan` in place (ee82569, 4be4f04: DTE publication, admission, DMA gate, flush/attach failure) + Kani `prove_amd_dte_publish_never_half_translates`, `prove_flush_failure_enters_no_dma`, blocked-entry decode; Kani mutants `kani-iommu-mutants.sh` (12279c2, 911f55d). Gaps: `iommu_plan` has no Verus gate mutants yet; VT-d/AMD-Vi table setup MMIO trusted | macaque, poodle |
| IO-2 DMA only to granted frames | PARTIAL | Verus `dma_ledger::{grant, owner}` in place (any capacity/history); `IommuSpace::map` PTE write Kani-bounded + model | macaque, poodle |
| IO-3 revoke before reuse | PARTIAL | Verus `DmaLedger::revoke` in place; `IommuSpace::unmap` PTE clear + IOTLB invalidation-wait ordering Kani/model only (12279c2 mutants) | macaque, poodle |
| KP-1 KPTI allowlist | PARTIAL | Verus `kpti_plan` in place (span pages + entry-stack page `stack_top_page`, FIXED over-mapping of 2 pages per entry stack); `.kentry`/`.kdata` section sources (PE headers / linker symbols) and `new_shadow` copy loop trusted | macaque, vole |
| KPTI exit stubs / ucr3 pair slot | PARTIAL | Kani swapgs decision; asm contract in progress | koala |
| Quotas (mem/PID/FD/disk) | PARTIAL | Verus `quota_step` in place: charge/refund step + any-length histories (5fe7dfb, 2 mutants); `Txn` charge/rollback through `txn_charge_step`/`txn_rollback_step` (030353d: `used - charged` fixed for any history, rollback restores the start exactly; 2 mutants; was Kani unwind 6). `TaskLedger` through `pids_{spawn,gone,reap}_step` with `lemma_pids_history` (any number of processes, any fork/clone/thread-exit/exec/exit/reap/`pids.max` history: used == live + threads + zombies; was Kani 3 slots unwind 9; 3 mutants); `FdTable::{install,alloc,take}` through `fd_occupy_step`/`fd_release_step` with `lemma_fd_history` (any table size and op history: charged == occupied slots, ledger == baseline + charged so Drop restores it; 3 mutants). Residue: `ObjLedger` CAS atomicity assumed; `try_inherit`/`from_slots_forced` occupancy counts still Kani | quota, eagle |
| Core scheduling | PROVED | Verus `coresched` (c1ee588): claim/release on production `core_claim`/`core_release`, any step sequence, no two tenants on one core; CAS atomicity is a hardware axiom | hatchling |
| Cross-tenant barriers | PROVED | Verus `mitigation_policy` in place (0b57388, 3 mutants): `policy` exact Linux bugs.c rule for all caps, `switch_actions` none on same tenant and full policy otherwise, `lemma_entry` inductive residue step (no tenant starts with another party's BTB/buffer/L1D residue for any entry sequence), POLICY encoding round-trips. Every path: `Gated` type + Ring 3 row (ddd9e7a). Trusted: IBPB/VERW/L1D_FLUSH hardware semantics | hatchling |
| Ring 3 dispatch through `ring3_gate` | PARTIAL | `percpu::Gated` token (c1ee588): Ring 3 entry and return-path CR3 load need it, only `gate_for` mints it; compile_fail doc-tests + `verify-ring3-gate.py`. Gap: tasks.rs context switches load user roots via raw `switch_pml4` and return by plain sysret ungated; fix in progress (hal-side GATED_ROOT recheck + KernelAs token) | hatchling |
| Fork CSPRNG reseed | PROVED | Every path by type: `SandboxRng` not `Clone`, built only by `from_hardware`/`fork`/`thaw` (each reseeds; `verify-ring3-gate.py`); Linux fork/exec/thaw contexts get `from_hardware` + `reseed_on_fork`. Verus `crates/kernel/verus/rng_core.rs` on production `rng_core::{step,reseed_mix}` (all `SandboxRng` state changes): reseed injective in the drawn entropy, xoshiro step injective, so distinct children never converge after ANY number of outputs; 3 mutants killed. Axiom: RDRAND/RDSEED yields distinct entropy | hatchling, humpback |
| Snapshot thaw clock | PROVED | Verus `crates/kernel/verus/clock_resync.rs` (2e5599a) on production `guest_mono`/`thaw_mono_lag`: exact resume and zero drift over all u64, freeze/thaw chains of any length, 2 mutants killed; Kani `prove_thaw_clock_*` | calf |
| Secrets out of tenants | PROVED (slot) + every-path lint | Kani host-key wipe + Verus slot protocol + `verify-secret-flow.py` (5 mutants) | dragon |
| 8 unsafe-module logic cores lifted whole to Verus (debugreg 047476c/fb0393d, cowref 9520f4f, dmaguard df169ff, mitigation 0b57388, xstate 689d3ea, privilege eb2a8c7, context fa7a380, serial fa7a380) | PROVED (logic) x8 | No Kani-only residue in their logic; only asm/hardware trusted. Details below | various |
| 17 unsafe modules with Kani `@proves_module` and Verus only for part (acpi, dmar, ivrs 16d6c97/e4ae230; ena, nvme, pci 684b59e; lapic eb2a8c7; smp fa7a380; tlb 308a998; highhalf, iommu, mm, paging, rng, syscall logic, trap, uaccess) | PARTIAL x17 | Kani bounded, production-connected; Verus pieces: Kani bounded, production-connected. Lifted to Verus (unbounded, all inputs): debugreg (`dr7_disarmed` exact over enable bits 0..7/13, reset disarmed, any enable bit arms; 2 mutants); cowref (`cowref_step`: share never wraps, put Last exactly at 0, slot index in bounds, conservation count == mappings-1 and exactly-once free over any unbounded history by induction; the `share_in`/`put_in`/`slot` CAS loops call these steps; 3 mutants); nvme CQE distrust (`nvme_cqe_decode`: completes only on expected phase + CID + SQID, stray entries consumed never completed; `nvme_cq_advance` head in ring, phase flips on wrap; 2 mutants; Kani `prove_nvme_cq_poll_hostile_ring`); trap IDT gate/TSS encodings (`trap_plan`: gate offset round-trip, IST <= 7, DPL 0 interrupt gate, TSS base/limit round-trip and type 0x89; 3 mutants) and highhalf relocation (`highhalf_plan`: DIR64 slot inside image, relocation moves exactly in-image pointers; 2 mutants), lifted from Kani | various |
| spinlock | PARTIAL | Loom exhaustive on production `SpinLock` (b8618dc) | raccoon |
| percpu identity asm (RDTSCP/WRMSR) | PROVED (logic) | Verus `percpu_id` (any input): `cpu_id` always `< MAX_CPUS`, WRMSR EDX:EAX from `tsc_aux_regs`, write-then-read round-trip exact and injective (distinct CPUs never share an id), RDTSCP feature bit exact; 2 mutants. Machine code: `scripts/verify-percpu-asm.py` checks the built image (all 104 inlined `rdtscp` copies + the TSC_AUX `wrmsr`): every site reached only on the CPUID-flag-set edge (reaching-definition dataflow), raw ECX only compared to 255 and selected by the clamp cmov, never otherwise read on any path (followed into callees), edx=0 on the write, flag written once from CPUID bit 27, no rdpid; 9 binary mutants killed, in verify-unsafe [6/6]. Trusted: RDTSCP/WRMSR hardware semantics, Win64 callee-saved ABI | guppy |
| boot (UEFI handoff, `ExitBootServices`) | PARTIAL | Verus `boot` in place: `push_plan` + `host_key::next_state` (2 mutants); memory-map walk after `ExitBootServices` through `efi_desc_offset`/`efi_usable` (c9b4691, 4 mutants: every descriptor read inside the reported map and `MEMORY_MAP_BUF` for any firmware `map_size`/`desc_size`, usable ranges page-aligned and non-wrapping; FIXED OOB read on oversized `map_size`, saturated page counts, unaligned starts). Residue: config-table RSDP scan and `GetMemoryMap`/`ExitBootServices` calls trust firmware pointers (unsafe, QEMU boot only) | bonehound, eagle |
| hwcap | PROVED | Verus `hwcap2_from_cr4` (any CR4: only bit 1, equals FSGSBASE) + mutant; shell is one `nomem` CR4 read (hardware trusted) | bonehound |
| rtc | PROVED | Verus `bcd`/`conv`/`decode`/`settled` (any CMOS bytes: exact field decode, 12h hour < 24, year >= 1900) + mutant; shell = out 0x70 (NMI off) / in 0x71 | bonehound |
| memtype | PROVED | Verus `mtrr_type`/`combine` (any MTRR set: SDM overlap rule) + mutant; fixed panic on nvar > 16 (clamped, test). Shell = read-only RDMSR/CR0 | bonehound |
| kstack | PARTIAL | Verus `guard_slot`/`guard_hit` + `boot_stack_top` (initial RSP exact, aligned, above guard; mutants) wired into the stack switch. BLOCKED for Verus: the stack-switch asm itself (Verus has no x86 semantics); text pinned by `scripts/verify-asm-contracts.py` (4 mutants, verify-unsafe). Built image checked by `scripts/verify-port-asm.py` (verify-unsafe step 6): exactly one `mov rsp; xor ebp,ebp; call; ud2` switch, top a 16-aligned rip-lea inside a writable non-code section (5 mutants). Stays PARTIAL: a binary check, not a proof | bonehound, guppy |
| e1000 | PARTIAL | Verus `e1000_ring` (descriptor offset/index/buffer location, RX decode + `rx_plan`) + mutant; fixed replay of a DD descriptor after a lost buffer grant (now halts RX, test). MMIO/DMA blocks: text contract only; QEMU-only driver | bonehound |
| lib (COM1, isa-debug-exit) | PARTIAL | Verus `uart_tx::tx_step` (any length, <= 16 bytes per THRE poll) + mutant. BLOCKED for Verus: `in`/`out` port asm (instruction semantics); text pinned by `scripts/verify-asm-contracts.py` (ports only COM1+0..7 and 0xF4, mutant self-test). Built image checked by `scripts/verify-port-asm.py`: DX reaching-def dataflow proves every one of 864 `in`/`out` sites uses a constant allowlisted port (COM1/0xF4 byte-wide, 0xF4 write-only, no string I/O; 5 mutants) | bonehound, guppy |
| syscall asm | PARTIAL | entry/exit stubs: `verify-entry-asm.py` symbolic execution of the built image (koala); MSR writes, handler transmute, XSAVE semantics trusted | bonehound |
| pagebuf | PROVED (view logic) | Verus `pagebuf_view::view_base` (any frame/offset): a view exists only for a non-placeholder page-aligned frame, equals its direct-map image with no wrap, and views of distinct frames are disjoint (`lemma_views_disjoint`); 2 mutants. Linearity: compile_fail doc-tests (no `Clone`, private frame). Trusted: direct map present | guppy |

Shell text contracts above: `python3 scripts/verify-hal-shells.py --mutants` (8 shells, 12 mutants); not yet wired into a gate script.

Count (each module once, recounted 2026-12-04 by eagle against the table
above at c9b4691): **PROVED 29 / PARTIAL 32 / UNPROVED 1** of 62 rows (47%
fully proved, 98% with some machine proof). Changes vs the previous 9/50/3
(stale): FA-3, FA-4 (36c51b5, 6a464fa), cross-tenant barriers (0b57388), the
8 whole-module Verus lifts split out of the old 25-module row; 9 rows already
PROVED (pid reach, rtc, hwcap, memtype, pagebuf, percpu, Ring 3, rng, clock)
were not reflected in the old count. Still UNPROVED: shm zap.
Next promotions: rootset, KP-1, IO-1..3, quotas (TaskLedger ghost), mount-ns
glue.

### Toolchain pins

| Tool | Pin |
| --- | --- |
| Verus | release `0.2026.11.29.f823b28`, x86_64-linux zip sha256 `1cb9ec46bb68674a46697f1abb50b2471eda7bd91604cc5fca616821678acb16`, Rust `1.100.0` (from `version.json`). Installed by `verify-verus.sh` into `/srv/rk/verus`. |
| Kani | the `rk-kani` cloud image (see `scripts/verify-unsafe.sh`) |

Verus sees production code through `#[path]` includes from `crates/hal/verus/*.rs`.
`verify-verus.sh` fails if a crate root contains anything but includes. Specs
live in the production file under `cfg_attr(verus_keep_ghost, verus_spec(..))`,
so plain rustc ignores them.

Kani proofs are **bounded** (`kani::unwind(N)`, small state). Verus proofs are
**unbounded** (all inputs, all loop iterations).

### Isolation invariants (AGENTS.md)

| Invariant | Status | Evidence | Gap |
| --- | --- | --- | --- |
| TLB rootset / PCID (no remote CPU caches a freed root) | **Partial** | Verus (0bc3599): `rootset_plan::prune_plan` (in place, kept slots untouched, cur/last kept when `ovf` cleared) and `lemma_scan_finds_stable_root`, all `SLOTS`, 3 mutants killed. Wired (218f0ec): production `rootset::prune` applies exactly that plan; Kani `prove_root_scope_skip_is_sound` (nondeterministic start state, non-atomic per-slot scan, `HOOK_STEPS=4`) and modelcheck Loom/Shuttle pass on it. The moving-prune hole (koala's gap A, b8618dc) is closed. PCID reuse (humpback's (ii)): Verus `pcid_reuse` protocol plus a per-CPU pending flush on CR3 load, candidate held until the NVMe irq marker flake is fixed (boar). | `ucr3` KPTI pair slot (`[r9+56]`) is not recorded by `note_cr3`; `note_cr3` CPU stability (IF=0 / same CPU) not proved. `ROOT_SCOPE` stays off until both are closed. |
| TLB shootdown | **Proved (Verus, any CPU count)** + Kani + Loom | Verus `crates/hal/verus/tlb_ack.rs` on production `tlb_ack::{blocks, after_publish}` (called by `all_acked`/`respond`): protocol state machine over any number of CPUs and responder instances, `lemma_trace_acked_implies_flushed`; mutants: ack of a newer generation than read, flush not after the read, off-by-one ack test (all killed). Kani `tlb.rs`: `prove_shootdown_ack_implies_no_stale_translation`, TSO variant, `prove_two_initiators_never_deadlock`, `prove_shootdown_live_all_cpu_counts`, `prove_plan_{addr,ctx,all}_sound`, `prove_local_dual_covers_kpti_pair`; Loom C2 for the production orderings | Sequentially consistent step model (orderings by Loom, 2 CPUs); IPI delivery and `flush_all` semantics are hardware |
| uaccess (user pointers) | **Proved (Verus, unbounded)** @b8cbc17 + Kani; was Partial | Verus `pt_core` (101 verified): range check, span validation, exact fault-recovery target. Kani `prove_uaccess_never_crosses_kernel_boundary` | `rep movsb` asm and the fixup trampoline (trusted unsafe) |
| Paging | **Proved (Verus, unbounded walk/map/unmap)** @b8cbc17 + Kani; was Partial | Verus `pt_core`: exact walk/map/unmap effect, W^X, U only on user ranges, cross-root non-interference, any table memory. Kani: 11 harnesses in `paging.rs` | Hardware MMU/TLB semantics; 4 pre-existing Kani failures (map_4k_exact_effect_and_wx, preserves_other_mappings, move_page_conserves_frame, permission_walk_matches_four_level_contract) also fail on d536938 |
| Frame allocator | Partial | `mm_proofs.rs::frame_lifecycle_zeroed_unique_and_tlb_safe`; FA-1/FA-2 Verus (frame_bump/scrub/stack); Loom `crates/modelcheck/tests/loom_frame_alloc.rs` on the production `FrameAllocator` under the production `SpinLock`: concurrent alloc / unlocked scrub+use / free keeps FA-1 (no frame shared) and FA-2 (zeroed before exposure), charged path keeps used <= memory.max. Mutants killed: free before use (Loom race), skipped scrub (FA-2 assert) | Concurrency is bounded: 2 frames, 2 threads x 2 rounds (preemption bound 3), 3 threads x 1 round (bound 1); not an unbounded proof |
| VFS root containment | **Proved (Verus, unbounded)** @a14477e + Kani | Verus `crates/kernel/verus/pathwalk.rs` on production `pathwalk` (25 verified): every walk result stays under the tenant root for any path length and symlink depth, 3 mutants killed. Kani: `prove_normalize_path_contained`, `prove_wired_walk_contained`, `prove_join_stays_under_source`, `prove_tar_component_contained`, `prove_rk_index_entry_hdr_contained`. Mount-ns composition (Verus `crates/kernel/verus/mount_path.rs`, 32 verified with the `pathwalk` specs, 2 mutants): production `is_under_bytes` / `is_normalized_bytes` (used by `MountTable::resolve`) equal their specs for any length, and `lemma_resolve_contained`: a normalized ns path under a mount target maps to a normalized backing path under the mount's `source` | `strip`/`join_under` String glue tied to the spec by Kani `prove_join_stays_under_source` (bounded); mount-op invariant that every `source` is normalized is by construction + tests |
| Quotas | **Proved (Verus, unbounded step + histories)** + Kani ledgers; fds charged @f979563 | Verus `crates/kernel/verus/quota_step.rs` on production `quota_step::{charge_step,uncharge_step}` (the only arithmetic of `Counter`, `TaskLedger` and every `ObjLedger` CAS attempt): exact spec for all inputs, and `lemma_history` for histories of any length (charges, refunds, `max` changes incl. lowering below usage): usage == start + accepted charges - accepted refunds, an accepted charge ends `<=` the limit in force; 2 mutants killed. Kani `quota.rs`: counter, txn (unwind 6), pid ledger (9), obj ledger (6), `prove_reset_releases_all`; FDS ledger: `FdTable` charges every occupied slot (EMFILE/ENFILE), all-or-nothing fork, Kani `prove_fdtable_charge_matches_slots`, `prove_fdtable_inherit_charges_survivors`. Thread pids audit (calf): clone charges before spawn, exit/exec/teardown release via `threads_gone`, leak audit at teardown | Txn rollback, pid ghost and FdTable charge now Verus (any length); fork-copy counts still Kani; ObjLedger CAS atomicity assumed |
| Core scheduling (no cross-tenant SMT) | Proved (Verus, unbounded) @c1ee588 + Kani @12abb5a | Verus `crates/hal/verus/coresched.rs` on production `hal::coresched` (`lemma_every_execution`, `lemma_dispatch_every_path`, 6 mutants); Kani `hal::percpu::prove_core_sched_no_cross_tenant_siblings` (2 SMT siblings, any 8-step claim/release/switch interleaving through production `core_claim`/`core_release`, tenants 1..3) + `prove_core_claim_admits_only_owner` (all inputs); QEMU `scripts/run-qemu-smt-coresched.sh` (`-smp 4,cores=2,threads=2`: sibling held off while CPU 0 owns the core, then runs; waits=1, leaked claims=0) | Atomicity of the CAS word is assumed (sequential-interleaving model); AWS metal SMT run pending |
| Cross-tenant barriers (IBPB/VERW) | Proved (decision) + structural every-path @12abb5a | `mitigation.rs::prove_cross_tenant_barrier`; `scripts/verify-ring3-gate.py`: every Ring 3 entry (`run_user`) and return-path CR3 switch (syscall `cr3`, `load_next_image`) goes through `percpu::ring3_gate` -> `enter_tenant`, kernel never calls raw barriers (mutant: drop gate in `load_next_image` -> FAIL). Fixed bypasses: AP `ap_dispatch` resume and control-plane `/exec` entered Ring 3 unfenced | Superseded @c1ee588: every-path is now type-level (`Gated` token, compile_fail doc-tests); kernel-mode `switch_pml4` from kernel/src still raw |
| Fork CSPRNG reseed | Proved (bounded) + every-path by type @12abb5a | `proofs.rs::prove_fork_rng_reseed_advances_epoch_and_diverges`, `prove_rng_fork_and_thaw_reseed` (unwind 6); `SandboxRng` is not `Clone`, fields private, copies only via reseeding `fork()` / `FrozenRng::thaw()` (snapshot); construction rules checked by `scripts/verify-ring3-gate.py` | Fresh `from_hardware` children rely on RDRAND quality |
| Snapshot thaw clock | Proved (bounded) | `prove_thaw_clock_resumes_exactly_and_never_goes_back`, `prove_thaw_clock_chain_composes` | |
| cgroup v2 cpu.stat billing (charge conservation, idle not charged, monotone cpu.stat) | **Proved (Verus, unbounded step + any-length histories)**; membership/weight not proved | Verus `crates/kernel/verus/cpu_acct.rs` on production `cpu_acct::{charge_step, stat_step}`: `charge_step` is the only arithmetic of `RunQueue::put_current`/`charge` (exact `now - since`, never decreases, a clock read behind the dispatch stamp charges 0, saturates instead of wrapping); `lemma_conservation`: per CPU, for any dispatch/release/sample history with nondecreasing clock, charged + idle == elapsed (busy billed once, idle never; a clone thawed after a freeze gap is charged only from its dispatch); `lemma_charge_monotone` (any history, any clock); `stat_step` is every `cpu.stat` read (`render_cpu_stat` via `stats::cpu_stat_monotone`): user/system/usage never decrease, usage = user + system >= raw usage, consistent samples reported exactly (`lemma_reads_monotone`); 5 mutants in `verify-verus.sh`. Bugs fixed: `cpu.stat` user/system could go backward (idle booked before the enclosing syscall's kernel time; usage source switch at session end), and `RunQueue::charge` restamped backward when the reader's clock was behind the dispatcher's (double-charged the gap). Host tests `runq::smp_charges_conserve_busy_time_and_skip_idle`, `cpu_acct::tests`; QEMU `cgroup_golden --require` (busy loop billed within 80%..wall+20 ms, 300 ms sleep < 30 ms billed, 200 back-to-back reads monotone, 2-thread busy billed within 80%..120% of process CPU time, cgroup.procs/threads under fork/exit/thread) | Per-CPU model is sequential (SCHED lock); attribution of each delta to exactly one task and per-task sum == total is host-tested, not proved (BTreeMap). cgroup.procs/threads membership: **Proved (Verus)** for the listing step `cgroup_members::collect` used by `tasks::cgroup_members` (`crates/kernel/verus/cgroup_members.rs`: only same-namespace non-zombie records listed, every such record listed, procs = main threads only; 4 mutants); gathering the records is not proved, and threads of a process running on another CPU list only its main thread until thread state is split (docs/THREAD-SMP.md). Thread ids are global tids, matching this kernel's `gettid` (not pid-namespace tids). cpu.weight share bounds: BLOCKED, production has no weighted scheduler (one tenant per host session; `sched::TenantAccounting` is unused), only the 1..=10000 parse (host test) |
| Snapshot decode | **Proved (Verus reader, unbounded)** @3257b9e + Kani steps | Verus `crates/kernel/verus/snapshot_reader.rs`: every read is panic-free and `count` is bounded by `max` and the bytes left, for inputs of any length (2 mutants); decoders are loops of these reads, Kani per-step harnesses + `prove_snapshot_decode_v{2,3}_panic_free_and_bounded` | Loop composition proved by Verus `snapshot_reader::records` (5ecd4a7, 1 mutant); per-record steps Kani |
| Cross-tenant pid / AF_UNIX reach | **Proved (Verus, unbounded)** @f3ceb1a, @30eb6b7, @9a3b37d | Verus `crates/kernel/verus/reach.rs` (2 mutants) + `scripts/verify-pid-reach.py` call-site lint (7 mutants, in gate). Earlier: Verus `crates/kernel/verus/unix_keys.rs`: `abstract_key` injective in `(ns, name)` and disjoint from `inode_key` for names of any length (2 mutants). Kani `prove_kill_reach_same_tenant_or_child`, `prove_zombie_reach_same_tenant_or_child`; fixed: `kill(pid, 0)` returned 0 for another tenant's zombie | Call-site completeness by lint (structural, not Verus) |
| IOMMU DMA isolation | Partial | 8 `iommu.rs` + 2 `dmar.rs` + `ivrs` + `dmaguard` harnesses | MMIO invalidation protocol, IOTLB, ATS/PASID, `.metal` acceptance |
| KPTI | Partial | `prove_user_root_kernel_half_supervisor_only`, `prove_local_dual_covers_kpti_pair`, `prove_paranoid_swapgs_decision` | Exit-stub asm and the per-CPU pair slot (see rootset row) |
| Secrets out of tenants | **Proved (slot) + every-path flow lint** | Kani `boot.rs::prove_host_key_taken_once_and_wiped` + Verus `host_key::next_state` (slot protocol); `scripts/verify-secret-flow.py` (in the Verus gate, 5 mutants): the loader is the only `host_key::set`, private `image_io::seal_key` the only `take`, the raw host key only feeds `tenant_key` and is wiped, the derived key lives only in the private `SEAL` static, every caller passes it only to `snapshot_seal::seal/open` and wipes its stack copy, and in `snapshot_seal` it reaches only the HMAC constructor. Tenants see only HMAC tags | HMAC-SHA256 PRF assumption; lint is structural (regex over source, not Verus); no model credentials exist in the kernel today (control plane keeps them host-side) |

#### Frame allocator, IOMMU, KPTI (macaque, unbounded Verus)

| # | Invariant | Status | Evidence | Gap |
| --- | --- | --- | --- | --- |
| FA-1 | No double allocation / double free | **Proved (bitmap, recycled stack, bump + coalesce, in place)** | `frame_bitmap::{take_free, release}`, `frame_stack::{push, pop, contains}`, `frame_bump::{carve, extend_down, coalesce}` called by `FrameAllocator::{alloc_frame, alloc_contiguous, dealloc_frame, coalesce_into_bump}` (Verus, any size/history): bump issues only never-issued frames, coalesce moves each frame recycled XOR never-issued, stack stays distinct. Model: `frame_spec` (4738582). | `SpinLock` exclusivity assumed; `coalesce`'s preconditions (recycled frames aligned and below their region's bump pointer) hold by construction in `mm.rs` but `mm.rs` itself is not Verus-checked |
| FA-2 | Frame zeroed before exposure | **Proved (in place, unbounded)** | `frame_scrub::scrub_span` (Verus) is the loop of `mm::scrub_before_exposure`, run by `mm::{alloc_frame, alloc_frame_charged, alloc_contiguous}` after the lock drops and before the token is returned: every frame `head + i*PAGE`, `i < count`, zeroed, exactly `count` scrubs, other frames unchanged. Caller closure: `scripts/check-frame-mints.sh` fails if any `FRAME_ALLOC.lock().alloc*` outside boot `init` skips it (must-fail checked). Kani H6 keeps the exact-once composition with the bitmap allocator. Model: `frame_spec`. | Trusted: `mm::zero_frame` (unsafe `write_bytes`) actually zeroes the frame, and its `frame_write_admitted` early return never fires for an issued frame (issued frames are aligned and outside the reserved heap by construction; not machine-checked) |
| FA-3 | Freed only after unmap and TLB ack | Partial (all release sites in place; ack truth open) | `frame_spec` (4738582), `tlb_retire::{may_release, reclaim_leaf, may_retire}` | Proved in place: every page-table release path (`map_4k_borrowed`, `cow_break_commit`, `move_range`, `destroy_user_pml4`, `unmap_4k_entry`, batched unmap, `retire_stale`) frees a present leaf's frame only after an acknowledged shootdown (stale leaves: same root, flush begun after the clear), else leaks. Not covered: that `tlb::flush_*` returns true only after every target CPU ran its invalidation (unsafe IPI path) |
| FA-4 | SharedFrame refcount conservation | Partial: `step` proved in place | `shared_refs::step` (Verus, any count: Inc/Dec move exactly one, no revival, no wrap, `Free` iff last ref). Model: `frame_spec`. | `RefTable` (probing, backward-shift delete) still `verifier::external`, Kani-bounded only; `mm::shared_inc/shared_dec` callers not covered |
| IO-1 | IOMMU fail-closed | **Proved (logic, in place)** | Verus `iommu_plan` (16 obligations, ee82569/4be4f04): admission, `dma_gate` (Failed => no DMA), `map_flush_end`/`attach_end` (grants released only after completed rollback invalidation). Kani: `prove_vtd_context_install_fail_closed`, `prove_amd_dte_publish_never_half_translates` (blocked DTE first, Q0 last; no prefix translates), `prove_flush_failure_enters_no_dma`. Bugs fixed: VT-d attach overwrote a live context entry. Mutants M1-M3 killed. | MMIO register access, fences and real hardware walk trusted; QEMU VT-d/AMD-Vi boots pass |
| IO-2 | DMA only to granted frames | **Proved (ledger Verus + PTE write Kani-bounded)** | `dma_ledger` (Verus); production `IommuSpace::map` + walk via Kani `prove_device_mapping_confined_to_domain` | Kani bounded depth; hardware walker trusted |
| IO-3 | Revocation complete before reuse | **Proved (Kani-bounded, in place)** | `DmaLedger::revoke` (Verus); `revoke_after` (clear, invalidate, release only on success) `prove_revoke_releases_only_after_invalidation`; `inv_sync` arm-ring-poll ordering `prove_inv_sync_wait_ordering`. Bug fixed: grant released before IOTLB flush completed. Mutants M4-M7 killed (kitten, 12279c2). | Queue MMIO and device completion semantics trusted |
| KP-1 | User page tables map only the `.kentry` allowlist | Partial: page selection proved in place | `kpti_plan::{in_span, span_bounds}` used by `paging::kpti::{allowed, map_span}` (Verus, any span): template pages are exactly those overlapping an allowlist span, wrapping spans refused. Model: `kpti_spec`. | TSS entry stacks now proved: `kpti_plan::stack_top_page` (Verus) yields one page base containing the interrupt frame `[top-256, top)` and slot block `[top, top+32)`; `build`/`allowed` use it, boot selftest checks the page below is unmapped. FIXED: the old span `[top-4096, top)` with `top = end-32` mapped 2 pages (8 KiB) of every entry stack into every user root. Still trusted: `.kentry`/`.kdata` sources (`highhalf::section`: PE header parse / linker symbols), the stack top values themselves (`entry_stack_tops`, unsafe TSS reads), `new_shadow` copy loop (unsafe) |

### Unsafe HAL modules

Tagged with a production-connected Kani harness (`@proves_module`): acpi,
context, cowref, debugreg, dmaguard, dmar, ena, highhalf, iommu, ivrs, lapic,
mitigation, mm, nvme, paging, pci, privilege, rng, serial, smp, syscall
(return-state logic only), tlb, trap, uaccess, xstate. Verus: tlb
(`rootset_plan`).

Listed as unproved or trusted in `scripts/unsafe-proof-ledger.txt`: e1000,
lib, syscall asm, kstack, memtype, hwcap, pagebuf, rtc. Not covered by either
list yet: boot (UNPROVED). spinlock is Loom-checked (modelcheck); `proofs` is
test-only. percpu: Kani on the
core-scheduling word transitions (`core_claim`/`core_release`); its RDTSCP/WRMSR
identity asm is not proved.

### Next proof targets

1. Rootset full invariant (unblocks `ROOT_SCOPE`): ucr3 pair slot, `note_cr3` CPU
   stability, and PCID reuse (humpback): (a) every CR3 write goes through
   `note_cr3`; (b) a NOFLUSH load of PCID p for root R only if this CPU's
   generation for p equals R's, else flush p first; (c) reusing a freed PML4
   frame bumps its generation. Repro: `refs/humpback/cowrestore` (1b3dcef) +
   `ROOT_SCOPE=true` fails `run-qemu-rustc` 3/3.
2. Verus, unbounded: page-table walk, frame allocator, snapshot decode loops.
3. ~~Core scheduling Kani/Verus proof.~~ Done (Kani, 12abb5a).
4. ~~Every-path reachability: fork reseed, IBPB/VERW on switch.~~ Done structurally (12abb5a); a Kani reachability proof is still open.

## Concurrency (model checking + Miri)

Loom (exhaustive, C11 memory model) and Shuttle (DFS / PCT / random
schedules) run the **production source files** (path-included through the
`hal::sync` shim, no copies) in `crates/modelcheck`. Gate:
`scripts/cloud-qemu.sh scripts/verify-modelcheck.sh` (or
`justrust test -p modelcheck --release`). Miri gate (UB, Stacked Borrows,
strict provenance) on every `hal`/`kernel` host unit test:
`scripts/cloud-qemu.sh --mem64 scripts/verify-miri.sh`; documented skips in
`scripts/miri-skip.txt`. Status as in (1); **VIOLATION** = the checker
found a real bug, fixed in the listed rev, old order kept as a
`should_panic` mutation check.

| # | Guarantee | Check | Rev | Bounds | Status |
|---|---|---|---|---|---|
| C1 | `SpinLock`: mutual exclusion, `try_lock`, `SpinLockGuard::unlocked` window | `tests/loom_spinlock.rs` (hal/src/spinlock.rs) | b8618dc | Loom exhaustive, 2-3 threads | PROVED |
| C2 | TLB shootdown: an acknowledged generation implies no stale translation | `tests/loom_tlb.rs` (hal/src/tlb_protocol.rs) | b8618dc | Loom exhaustive, 2 CPUs | PROVED |
| C3 | `rootset` skip soundness vs concurrent `note`/`prune` (IRQ at every step) | `shuttle_tlb::rootset_skip_is_sound_against_concurrent_note_and_prune` | b8618dc | PCT d3 + random, 20000 iters/step | VIOLATION fixed: `prune` moved a kept root between slots, a torn `holds()` scan skipped a CPU with a stale entry (missed by the Kani model, which scans atomically) |
| C4 | PCID retention: switch away (NOFLUSH) and back with a prune in between | `shuttle_tlb::rootset_pcid_retention_switch_away_and_back` | 63b2505 | same | PROVED |
| C5 | KPTI entry/exit stubs' raw CR3 loads (`gs:[48]`/`[56]`, no `note_cr3`), prune while on the shadow root | `shuttle_tlb::rootset_kpti_raw_stub_cr3_loads` | 26bc01a | same, 48 IRQ positions | PROVED (sound: the stubs only load the published pair of the noted root, kept as `last`); ROOT_SCOPE stays false |
| C6 | Cross-process futex: a waiter that blocked on the old value is woken by a later FUTEX_WAKE (parked-thread and single-thread paths) | `src/kernel_futex.rs` (kernel/src/linux_abi/futex_shared.rs, tasks::futex_wait order) | 5ac8b13 | Shuttle DFS exhaustive | VIOLATION fixed: check-then-arm lost the wakeup; now arm, re-read, cancel+EAGAIN (Linux order) |
| C7 | CoW break after an unacknowledged shootdown never loses a write through a stale writable entry | `tests/shuttle_cow_timeout.rs` (protocol model of paging cow + `tlb::stale_possible`) | 26bc01a | PCT d3 + random | VIOLATION fixed (TLA+ `tlb_timeout`, scorpion): shootdowns escalate (re-sent), a final timeout taints, CoW break re-flushes before copying |
| C8 | `hal` + `kernel` host unit tests free of UB under Miri | `scripts/verify-miri.sh` | 05d15a0 | strict provenance | OPEN: discovery run in progress; asm-only tests skipped with reasons |
| C9 | IPI kick vs tickless idle (K-d): once a wake ends, no CPU stays halted (timer masked by `idle_timer_plan(None)`) while the run queue has work for it | `src/kernel_idle_kick.rs` (production `runq.rs` `RunQueue::enqueue` + `Kicker`, `idle_timer::idle_timer_plan`; idle order of `tasks::pick` / `ap_dispatch`) | dove | Shuttle PCT d3, 3000 iters; 2 mutants (no kicker, AP idle hook with IF=1) fail | VIOLATION fixed: (1) `futex_wake_shared` enqueued without a kick, so a BSP halted with no timer slept until the waker's CPU next scheduled; (2) the AP park loop (`smp.rs`) ran the idle hook with IF=1, so a kick after its empty-queue check was consumed before the next `hlt`. Now every enqueue IPIs one idle CPU (one API) and the AP hook runs IF=0. QEMU `-smp 4` gate (`run-qemu-rustc-smp4.sh`, `sched_probe xwake`): AP futex wake of the halted BSP root, median 181 us. Model is bounded (2 idle CPUs, 2 wakes); IPI delivery and `sti; hlt` atomicity are trusted hardware |
| C10 | Snapshot `freeze(FREEZE_TREE)` vs tree members running on other CPUs: the capture never sees a torn member state | `src/kernel_freeze.rs` (production gate `kernel/src/freeze_gate.rs::running_in_tree`, called by `live_snapshot::freeze` under `SCHED`) | dove | Shuttle PCT d3, 5000 iters; mutant (capture without the gate) tears | PROVED (bounded: 2 members incl. a grandchild, 2 dispatch rounds each). Relies on dispatch/park only under `SCHED` (as `ap_dispatch`/`off_cpu`), not separately proved; shared-memory writers outside the tree are out of scope (`protect_shm`) |
| OPEN | REMOTE_SIG delivery vs park; frame-allocator lock (hog: `tests/loom_frame_alloc.rs`) | | | | OPEN |
