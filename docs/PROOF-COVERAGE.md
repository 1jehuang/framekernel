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
| K-b1 | each user byte copied at most once per call | H7 (HAL half) + uaccess ledger | `uaccess_proofs.rs` (Kani) | humpback | PARTIAL (audited, not proved for all paths). HAL: per-syscall copied-range ledger (`uaccess_ledger.rs`, `uaccess-ledger` feature, zero code in release); Kani proves `record` flags a fetch iff it shares a byte with an earlier consumed fetch, `overlaps` exact, `trim_last` only shrinks (6 mutants killed). Audit: `FEATURES=uaccess-ledger ./scripts/run-qemu.sh` panics on any re-fetch; full QEMU suite clean (mutant: dropping the C-string `consumed_prefix` trim fails the boot with execve re-fetch). Fixed: `copy_to_user` is one page walk (CoW shares found by the permission walk, `prove_stop_at_cow_matches_write_walk`; pre-break + re-walk only from the first CoW page). Also fixed a pre-existing failing harness (`prove_permission_walk_matches_four_level_contract` spec lacked the CoW-write allowance). Trusted: callers discard a failed copy's prefix; syscalls outside the suite are unaudited |
| K-b2 | each fresh frame zeroed exactly once | H6 + `check-no-double-zero.py` | | | PROVED (HAL) + gated (callers) |
| K-b3 | snapshot freeze/fork/rollback O(1) in data size | `crates/kernel/tests/snapshot_o1.rs` (ghost cost counter: counting allocator, production `snapshot::{freeze,thaw}`, `CowVfs::{snapshot,fork,fork_from,rollback}`) | HEAD | 8 vs 4096 files, 1 B vs 256 KiB files, 1 vs 64 layers | PARTIAL (test, not a proof): allocations, frees and bytes of every op are IDENTICAL across data sizes (3 mutants adding a layer walk to freeze/fork_from/rollback fail it). Found: a sandbox's first rollback frees one quota `charges` entry per name it ever created (amortised O(1) per created name, later rollbacks O(1)). Open: `CowVfs::snapshot` writes back live shm mappings (O(shared pages)); process freeze `paging::clone_user_pml4` is O(mapped pages); each freeze adds a layer, so lookups are O(layer depth); no Kani/Verus bound yet |
| K-c | IPIs only to CPUs that may hold the stale translation, with safety | TLA+ rootset/PCID model (humpback, koala, scorpion) | 5ae0d19 | - | OPEN: root scoping is disabled (`ROOT_SCOPE=false`, 5ae0d19), so shootdowns currently target every user CPU. Needs the TLA+ model + refinement to the `tlb` code before re-enabling |
| K-d | idle tenant causes no periodic kernel work | APs: Kani `trap` `cost_idle_ap_takes_no_ticks` (production `ap_tick_plan`). BSP: Verus `idle_timer::idle_timer_plan` (in place, every input): no pending deadline arms no timer (LAPIC masked), a deadline arms one one-shot with count >= 1 firing at or before it, only an uncalibrated LAPIC keeps the periodic tick; 3 mutants. `trap::idle_until_deadline` programs exactly that plan before the idle `hlt` (LAPIC calibrated against the TSC at first arm) and restores the 4 ms periodic tick on wake, so running tasks stay preemptible. QEMU (rustc gate, `run-qemu-rustc.sh` mandatory marker): one task asleep 2 s takes bsp_timer_irqs=3 ap_ticks=0 over 2108 ms (periodic: ~527) | HEAD | APs: 6-step dispatch sequences; BSP plan: all inputs | PROVED (plan) + QEMU-measured. Trusted: LAPIC register semantics, TSC calibration accuracy. Not yet on AWS metal (TSC-deadline mode unused; LAPIC one-shot only) |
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
| AF_UNIX abstract keys per namespace | PROVED | Verus `unix_keys` (30eb6b7) | net |
| Cross-tenant pid reach | PROVED | Verus `reach.rs` (f3ceb1a, 2 mutants) + `verify-pid-reach.py` every-path lint (38 syscalls, 7 mutants) in the verify-verus gate | calf |
| Mount-namespace composition of root containment | PARTIAL | Kani `prove_wired_walk_contained` (unwind 14) | open |
| TLB rootset / PCID | PARTIAL | Verus `rootset_plan` in place + Kani + Loom; PCID reuse candidate held | raccoon |
| TLB shootdown ack | PROVED (protocol, any CPU count) | Verus `tlb_ack` (a5f2d98): `lemma_trace_acked_implies_flushed`, any N CPUs, any interleaving, nested/concurrent responders: once no CPU `blocks` g, every target fully flushed after g was published; production `all_acked`/`respond` call the proved `blocks`/`after_publish`; 3 mutants. Orderings: Loom (b8618dc). Trusted: IPI delivery, `flush_all` invalidates every PCID (hardware) | raccoon, vole |
| uaccess | PROVED (logic) | Verus `pt_core` (b8cbc17, any address/length): `is_valid_user_range`, `validate_copy_span` (Ok iff range valid and every page accepted, else EFAULT), `fault::recovery_target` exact (only kernel-mode copy-site faults recover) + Kani. `rep movsb` asm itself trusted | wyvern |
| Paging walk/map/unmap | PROVED (logic) | Verus `pt_core` (b8cbc17, unbounded table memory): `map_4k_in`/`unmap_4k_entry_in`/`walk_to_l1`/`leaf_entry_in` exact effect, W^X refused, FLAG_USER only on user ranges, cross-root non-interference; 6 mutants killed. Kani harnesses kept. Hardware MMU/TLB trusted | wyvern |
| shm zap coverage (every mapper: cur, parked, running on another CPU) | UNPROVED | QEMU `snap_xboot` `running_mapper_sees_write` (fails 3/3 without the fix); Kani model of the cur/parked/`running_mm` walk + try_lock retry planned (PARTIAL) | wolf |
| FA-1 no double alloc/free | PROVED (logic) | Verus in place: bitmap+stack, and `frame_bump::{carve, extend_down, coalesce}` (bump path + stack-full coalescing, any region/history, 4 mutants killed). `SpinLock` exclusivity and the caller-side `below`/aligned preconditions in `mm.rs` (not Verus-checked) assumed | macaque |
| FA-2 zero before exposure | PROVED (logic) | Verus in place `frame_scrub::scrub_span` (body of `mm::scrub_before_exposure`, any count: every issued frame zeroed, exactly `count` scrubs, nothing else touched; 2 mutants killed) + gate in `check-frame-mints.sh`: every `FRAME_ALLOC` issue outside boot `init` returns through it. Trusted: `zero_frame` memset meets the `Scrubber` contract | macaque |
| FA-3 free only after unmap + TLB ack | DONE | in place (`tlb_retire`, all release sites, 7df6223); ack truth: `tlb_ack` theorem on production `all_acked` (a5f2d98), the only true-return of `shootdown` besides no-remote-target; trusted: IPI delivery, `flush_all` hardware | macaque, vole, dromedary |
| FA-4 SharedFrame refcount | DONE | Verus `step` + `RefTable` (find/register/apply/remove_slot) in place | dromedary |
| IO-1 IOMMU fail-closed | PARTIAL | model + Kani | macaque |
| IO-2 DMA only to granted frames | PARTIAL | Verus `dma_ledger` in place; PTE write model-only | macaque |
| IO-3 revoke before reuse | PARTIAL | Verus revoke in place; IOTLB wait ordering not covered | macaque |
| KP-1 KPTI allowlist | PARTIAL | Verus `kpti_plan` in place (span pages + entry-stack page `stack_top_page`, FIXED over-mapping of 2 pages per entry stack); shadow PML4 copy now safe `walk::fill_shadow_in` (Kani `proves_fill_shadow`, off-by-one mutant killed); built image checked by `check-kpti-image.py` (section alignment/no shared pages, every `.kentry` stub placed and nothing else, reviewed `.kdata` allowlist, `rk_kpti_ring0_fatal` pre-CR3 contract; 11 mutants) in run-qemu + verify-unsafe. TSS entry stacks now come from Verus `tss_slot`/`ap_stack_slots` (ledger, raw TSS only cross-checked); runtime sections pass Verus `entry_sections_ok` and must equal the post-link stamp written by `check-kpti-image.py --stamp` (fatal on mismatch, boot logs `sections attested`; 5 Verus mutants). Still trusted: entry asm (translation-validated, not proved), `highhalf::section` parse only up to the stamp cross-check (relative RVAs) | macaque, vole |
| KPTI exit stubs / ucr3 pair slot | PARTIAL | Kani swapgs decision; asm contract in progress | koala |
| Quotas (mem/PID/FD/disk) | PARTIAL+ | Verus unbounded charge/refund step + any-length histories (`quota_step`); Kani bounded ledgers | quota |
| Core scheduling | PROVED | Verus `coresched` (c1ee588): claim/release on production `core_claim`/`core_release`, any step sequence, no two tenants on one core; CAS atomicity is a hardware axiom | hatchling |
| Cross-tenant barriers | PARTIAL | Kani decision (bounded); every-path now by the `Gated` type (row below) | hatchling |
| Ring 3 dispatch through `ring3_gate` | PROVED | `percpu::Gated` token (c1ee588): Ring 3 entry and return-path CR3 load need it, only `gate_for` mints it; compile_fail doc-tests. tasks.rs gap closed: raw in-handler `switch_pml4` can no longer reach Ring 3, since `handle_syscall`/`handle_page_fault` sample CR3 on entry and restore it before any ungated return via `ring3_root::fix_root` (Verus: any switch sequence, plain return resumes on the entry root, SwitchTask/Exit left to the gate; 2 gate mutants + 1 manual killed); `verify-ring3-gate.py` check 5 pins the wiring. Trusted: SwitchThread siblings share the root; preempt-hook images go through the HAL gate | humpback |
| Fork CSPRNG reseed | PROVED | Every path by type: `SandboxRng` not `Clone`, built only by `from_hardware`/`fork`/`thaw` (each reseeds; `verify-ring3-gate.py`); Linux fork/exec/thaw contexts get `from_hardware` + `reseed_on_fork`. Verus `crates/kernel/verus/rng_core.rs` on production `rng_core::{step,reseed_mix}` (all `SandboxRng` state changes): reseed injective in the drawn entropy, xoshiro step injective, so distinct children never converge after ANY number of outputs; 3 mutants killed. Axiom: RDRAND/RDSEED yields distinct entropy | hatchling, humpback |
| Snapshot thaw clock | PROVED | Verus `crates/kernel/verus/clock_resync.rs` (2e5599a) on production `guest_mono`/`thaw_mono_lag`: exact resume and zero drift over all u64, freeze/thaw chains of any length, 2 mutants killed; Kani `prove_thaw_clock_*` | calf |
| Secrets out of tenants | PROVED (slot) + every-path lint | Kani host-key wipe + Verus slot protocol + `verify-secret-flow.py` (5 mutants) | dragon |
| 25 unsafe modules with Kani `@proves_module` (acpi, context, cowref, debugreg, dmaguard, dmar, ena, highhalf, iommu, ivrs, lapic, mitigation, mm, nvme, paging, pci, privilege, rng, serial, smp, syscall logic, tlb, trap, uaccess, xstate) | PARTIAL x25 | Kani bounded, production-connected. Lifted to Verus (unbounded, all inputs): debugreg (`dr7_disarmed` exact over enable bits 0..7/13, reset disarmed, any enable bit arms; 2 mutants); cowref (`cowref_step`: share never wraps, put Last exactly at 0, slot index in bounds, conservation count == mappings-1 and exactly-once free over any unbounded history by induction; the `share_in`/`put_in`/`slot` CAS loops call these steps; 3 mutants); dmaguard (`dmaguard_step`: claim refuses exactly on the forbidden tag, else sets tag to exactly `want` so never USER+DMA, other 31 frames of the word untouched, clear mask zeroes exactly one tag, slot in bounds with even shift <= 62, all words by bit_vector; `claim_in`/`clear_in`/`slot` call these; 3 mutants); mitigation (`mitigation_policy`, re-exported by `mitigation`: `policy` exact Linux bugs.c rule for all caps, `switch_actions` none on same tenant and full policy on any party change, inductive residue step: covered BTB/buffers/L1D hold only the entering tenant after the chosen barriers for any entry sequence, POLICY atomic encoding round-trips; 3 mutants; barrier asm stays HAL trust); xstate (`xstate_plan`, re-exported by `xstate`: `plan_xcr0` enables iff CPUID has XSAVE+AVX+x87/SSE/AVX and AVX at 576 fits the area, and then only XCR0=0b111 with the header inside the area; `plan_save_mode` exact; 3 mutants; xsetbv/xsave asm stays HAL trust); tlb local flush selection (`tlb_plan`, re-exported by `tlb`: against an SDM hits/legal model, `plan_addr`/`plan_ctx`/`plan_all`/`plan_all_nonglobal` never #GP/#UD and invalidate what they promise for every caps/PCID/VA/global bit, `plan_local_dual` covers the KPTI pair global or not; 3 mutants; shootdown protocol proofs in `tlb` stay Kani); lapic (`lapic_plan`, used by `detect_with`/`read_with`/`write_with`/`send_ipi_with`: IA32_APIC_BASE write sets EN and never clears EXTD, x2APIC only MSRs 0x800..=0x83F, xAPIC MMIO aligned inside the 4 KiB page, ICR dest encoding; 3 mutants; ICR write order stays Kani); privilege (in place: `sanitize_user_rflags` exact (IOPL/NT/RF/VM/VIF/VIP/reserved clear, IF set, user bits kept, idempotent), `checked_return_state`/`checked_user_entry` admit exactly RIP/FS < USER_MAX and RSP <= USER_MAX (canonical lower half), `paranoid_needs_swapgs`/`is_user_gs_base` exact for any slot range (Kani had n <= 64); 3 mutants); context (`context_slot::return_slot_offset`, used by `CpuContext::new_with_stack`: exact for every base/len, slot inside the stack, 16-byte aligned, 16 below the aligned top; 2 mutants); smp (`smp_stack::ap_stack_top` aligned and inside the allocation for every page-aligned base and page count (Kani had pages <= 64); 1 mutant; boot-page byte layout stays Kani); serial (`serial_window`: `valid_window` exact, every `reg_addr(0..8)` in-window, aligned, overflow-free for every field value; all constructors gate on it; 2 mutants); ena (`ena_slots`: admin/I-O slots aligned inside their frames, doorbell admission exact, RX buffer index bounded; 3 mutants); nvme (`nvme_plan`: doorbell in window for every qid/DSTRD, SQ/CQ slots in frame, `nvme_prp_plan` exact; 2 mutants; closure-based `nvme_prps_granted` stays Kani); pci (`pci_cfg::config_address` well formed and injective; 1 mutant; stateful BAR probe/assign and MSI-X device models stay Kani); acpi (`acpi_madt::parse_madt_bytes`, index-based: panic-free and bounded for every byte string; 3 mutants); dmar (`dmar_parse::parse_dmar_bytes`, index-based at production capacities: no over-read, counts bounded, unit bases non-zero 4 KiB-aligned, RMRR base <= limit, scopes 1..=6 masked hops; 4 mutants) | various |
| spinlock | PARTIAL | Loom exhaustive on production `SpinLock` (b8618dc); `Sync` needs `T: Send` and guard-outlives-lock rejected by compile_fail doc-tests with a compiling control | raccoon |
| percpu identity asm (RDTSCP/WRMSR) | PROVED (logic) | Verus `percpu_id` (any input): `cpu_id` always `< MAX_CPUS`, WRMSR EDX:EAX from `tsc_aux_regs`, write-then-read round-trip exact and injective (distinct CPUs never share an id), RDTSCP feature bit exact; 2 mutants. Machine code: `scripts/verify-percpu-asm.py` checks the built image (all 104 inlined `rdtscp` copies + the TSC_AUX `wrmsr`): every site reached only on the CPUID-flag-set edge (reaching-definition dataflow), raw ECX only compared to 255 and selected by the clamp cmov, never otherwise read on any path (followed into callees), edx=0 on the write, flag written once from CPUID bit 27, no rdpid; 9 binary mutants killed, in verify-unsafe [6/6]. Trusted: RDTSCP/WRMSR hardware semantics, Win64 callee-saved ABI | guppy |
| boot (UEFI handoff, `ExitBootServices`) | PARTIAL | Verus `boot` in place: `push_plan` (region table in bounds for any count, merges only exact neighbours) + `host_key::next_state` (only `set` fills the slot, one `take` empties it, TAKEN absorbing) + 2 mutants; shell text contract. `ExitBootServices`/memory-map walk in boot-uefi: QEMU boot only | bonehound |
| hwcap | PROVED | Verus `hwcap2_from_cr4` (any CR4: only bit 1, equals FSGSBASE) + mutant; shell is one `nomem` CR4 read (hardware trusted) | bonehound |
| rtc | PROVED | Verus `bcd`/`conv`/`decode`/`settled` (any CMOS bytes: exact field decode, 12h hour < 24, year >= 1900) + mutant; shell = out 0x70 (NMI off) / in 0x71 | bonehound |
| memtype | PROVED | Verus `mtrr_type`/`combine` (any MTRR set: SDM overlap rule) + mutant; fixed panic on nvar > 16 (clamped, test). Shell = read-only RDMSR/CR0 | bonehound |
| kstack | PARTIAL | Verus `guard_slot`/`guard_hit` (no wrap, table in bounds) + mutant; fixed guard table undersized (8 -> 10 per AP), silent drop, `g+PAGE+64` overflow (tests). Verus `boot_stack_top` (initial RSP exact, 16-byte aligned, all stack bytes above the guard, no wrap; 1 mutant) wired into the stack switch; asm text pinned by `scripts/verify-asm-contracts.py` (in verify-unsafe.sh, 4 mutants) | bonehound, guppy |
| e1000 | PARTIAL | Verus `e1000_ring` (descriptor offset/index/buffer location, RX decode + `rx_plan`, MMIO `reg_addr`: every `rd`/`wr` is 4-byte aligned and inside BAR0) + mutants; fixed replay of a DD descriptor after a lost buffer grant (now halts RX, test). descriptor/buffer DMA blocks: text contract only; QEMU-only driver | bonehound |
| lib (COM1, isa-debug-exit) | PARTIAL | Verus `uart_tx::tx_step` (never more than 16 bytes outstanding per THRE poll, any length) + mutant; port asm pinned by `scripts/verify-asm-contracts.py` (exact instruction/options, ports only COM1+0..7 and 0xF4, mutant self-test); instruction semantics trusted | bonehound, guppy |
| syscall asm | PARTIAL | entry/exit stubs: `verify-entry-asm.py` symbolic execution of the built image (koala); SYSCALL MSRs (EFER/STAR/LSTAR/FMASK) read back on BSP and every AP and checked against Verus `syscall_msr::msrs_ok` (exact STAR, FMASK clears IF/TF/DF/AC/NT, LSTAR in `.kentry`; 3 mutants, QEMU boot line); XSAVE/XRSTOR ordering + RFBM == XCR0_MANAGED + zeroed header checked by verify-entry-asm (25aa89d, 5 mutants); handler transmute, XSAVE semantics trusted | bonehound |
| pagebuf | PROVED (view logic) | Verus `pagebuf_view::view_base` (any frame/offset): a view exists only for a non-placeholder page-aligned frame, equals its direct-map image with no wrap, and views of distinct frames are disjoint (`lemma_views_disjoint`); 2 mutants. Linearity: compile_fail doc-tests (no `Clone`, private frame). Trusted: direct map present | guppy |

Shell text contracts above: `python3 scripts/verify-hal-shells.py --mutants` (8 shells, 12 mutants); not yet wired into a gate script.

Count (each module once, refreshed 2026-12-04 after c1ee588, 2e5599a, a4780c2,
7df6223; shm zap row added): **PROVED 9 / PARTIAL 50 / UNPROVED 3** of 62 rows, so 15% fully
proved and 95% with some machine proof. Next promotions to PROVED,
which already have an in-place Verus component: rootset, FA-1, FA-4, IO-2, IO-3,
KP-1, and pt_core (wyvern).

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
| Frame allocator | Partial | `mm_proofs.rs::frame_lifecycle_zeroed_unique_and_tlb_safe` | Arbitrary histories, concurrency (Verus target) |
| VFS root containment | **Proved (Verus, unbounded)** @a14477e + Kani | Verus `crates/kernel/verus/pathwalk.rs` on production `pathwalk` (25 verified): every walk result stays under the tenant root for any path length and symlink depth, 3 mutants killed. Kani: `prove_normalize_path_contained`, `prove_wired_walk_contained`, `prove_join_stays_under_source`, `prove_tar_component_contained`, `prove_rk_index_entry_hdr_contained`. Mount-ns composition (Verus `crates/kernel/verus/mount_path.rs`, 32 verified with the `pathwalk` specs, 2 mutants): production `is_under_bytes` / `is_normalized_bytes` (used by `MountTable::resolve`) equal their specs for any length, and `lemma_resolve_contained`: a normalized ns path under a mount target maps to a normalized backing path under the mount's `source` | `strip`/`join_under` String glue tied to the spec by Kani `prove_join_stays_under_source` (bounded); mount-op invariant that every `source` is normalized is by construction + tests |
| Quotas | **Proved (Verus, unbounded step + histories)** + Kani ledgers; fds charged @f979563 | Verus `crates/kernel/verus/quota_step.rs` on production `quota_step::{charge_step,uncharge_step}` (the only arithmetic of `Counter`, `TaskLedger` and every `ObjLedger` CAS attempt): exact spec for all inputs, and `lemma_history` for histories of any length (charges, refunds, `max` changes incl. lowering below usage): usage == start + accepted charges - accepted refunds, an accepted charge ends `<=` the limit in force; 2 mutants killed. Kani `quota.rs`: counter, txn (unwind 6), pid ledger (9), obj ledger (6), `prove_reset_releases_all`; FDS ledger: `FdTable` charges every occupied slot (EMFILE/ENFILE), all-or-nothing fork, Kani `prove_fdtable_charge_matches_slots`, `prove_fdtable_inherit_charges_survivors`. Thread pids audit (calf): clone charges before spawn, exit/exec/teardown release via `threads_gone`, leak audit at teardown | Ledger composition (Txn rollback, pid ghost) still Kani-bounded; ObjLedger CAS atomicity assumed |
| Core scheduling (no cross-tenant SMT) | Proved (Verus, unbounded) @c1ee588 + Kani @12abb5a | Verus `crates/hal/verus/coresched.rs` on production `hal::coresched` (`lemma_every_execution`, `lemma_dispatch_every_path`, 6 mutants); Kani `hal::percpu::prove_core_sched_no_cross_tenant_siblings` (2 SMT siblings, any 8-step claim/release/switch interleaving through production `core_claim`/`core_release`, tenants 1..3) + `prove_core_claim_admits_only_owner` (all inputs); QEMU `scripts/run-qemu-smt-coresched.sh` (`-smp 4,cores=2,threads=2`: sibling held off while CPU 0 owns the core, then runs; waits=1, leaked claims=0) | Atomicity of the CAS word is assumed (sequential-interleaving model); AWS metal SMT run pending |
| Cross-tenant barriers (IBPB/VERW) | Proved (decision) + structural every-path @12abb5a | `mitigation.rs::prove_cross_tenant_barrier`; `scripts/verify-ring3-gate.py`: every Ring 3 entry (`run_user`) and return-path CR3 switch (syscall `cr3`, `load_next_image`) goes through `percpu::ring3_gate` -> `enter_tenant`, kernel never calls raw barriers (mutant: drop gate in `load_next_image` -> FAIL). Fixed bypasses: AP `ap_dispatch` resume and control-plane `/exec` entered Ring 3 unfenced | Superseded @c1ee588: every-path is now type-level (`Gated` token, compile_fail doc-tests); kernel-mode `switch_pml4` from kernel/src still raw |
| Fork CSPRNG reseed | Proved (bounded) + every-path by type @12abb5a | `proofs.rs::prove_fork_rng_reseed_advances_epoch_and_diverges`, `prove_rng_fork_and_thaw_reseed` (unwind 6); `SandboxRng` is not `Clone`, fields private, copies only via reseeding `fork()` / `FrozenRng::thaw()` (snapshot); construction rules checked by `scripts/verify-ring3-gate.py` | Fresh `from_hardware` children rely on RDRAND quality |
| Snapshot thaw clock | Proved (bounded) | `prove_thaw_clock_resumes_exactly_and_never_goes_back`, `prove_thaw_clock_chain_composes` | |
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
| FA-3 | Freed only after unmap and TLB ack | Proved in place (release sites + ack truth; hardware trusted) | `frame_spec` (4738582), `tlb_retire::{may_release, reclaim_leaf, may_retire}` | Proved in place: every page-table release path (`map_4k_borrowed`, `cow_break_commit`, `move_range`, `destroy_user_pml4`, `unmap_4k_entry`, batched unmap, `retire_stale`) frees a present leaf's frame only after an acknowledged shootdown (stale leaves: same root, flush begun after the clear), else leaks. Ack truth: `tlb::flush_*` returns `shootdown`'s result (`flush_page_targets`), which is true only with no remote target or when production `all_acked` holds, and Verus `tlb_ack::lemma_trace_acked_implies_flushed` shows that means every target flushed after the PTE change (any CPU count). Trusted: IPI delivery, `flush_all` invalidating every PCID |
| FA-4 | SharedFrame refcount conservation | Proved in place: `step` + `RefTable` | `shared_refs::step` (Verus, any count: Inc/Dec move exactly one, no revival, no wrap, `Free` iff last ref). Model: `frame_spec`. | `RefTable` proved for any table: linear-probing invariant kept by register and backward-shift delete, abstract map changes exactly at the touched frame (`map`), count/len agree, 3 mutants. Not covered: `mm::shared_inc/shared_dec` callers, `extra_refs` |
| IO-1 | IOMMU fail-closed | Partial (model) | `iommu_spec` (4738582) | Model of a proof; does not yet cover `iommu.rs` VT-d/AMD-Vi table setup (unsafe MMIO) |
| IO-2 | DMA only to granted frames | **Proved (ledger, in place)** | `dma_ledger::DmaLedger::{grant, owner}` (Verus, any capacity/history): ledger exclusive, grant never takes another domain's or `DID_IOMMU` frame, failure changes nothing. Model: `iommu_spec`. | `IommuSpace::map` page-table write and hardware walk still model-only (Kani bounded) |
| IO-3 | Revocation complete before reuse | Partial: ledger revoke proved in place | `DmaLedger::revoke` (Verus): only the owner revokes, after it the frame has no owner and others are unchanged. Model: `iommu_spec`. | `IommuSpace::unmap` PTE clear + IOTLB invalidation-wait ordering not covered (unsafe MMIO) |
| KP-1 | User page tables map only the `.kentry` allowlist | Partial: page selection proved in place | `kpti_plan::{in_span, span_bounds}` used by `paging::kpti::{allowed, map_span}` (Verus, any span): template pages are exactly those overlapping an allowlist span, wrapping spans refused. Model: `kpti_spec`. | TSS entry stacks now proved: `kpti_plan::stack_top_page` (Verus) yields one page base containing the interrupt frame `[top-256, top)` and slot block `[top, top+32)`; `build`/`allowed` use it, boot selftest checks the page below is unmapped. FIXED: the old span `[top-4096, top)` with `top = end-32` mapped 2 pages (8 KiB) of every entry stack into every user root. `new_shadow` copy: safe generic `walk::fill_shadow_in` over `ActiveTables`, Kani `proves_fill_shadow` (any table contents: user slots from the root, kernel slots from the template, only the shadow written). Image facts the plan assumes are gated on the built image by `scripts/check-kpti-image.py --selftest` (run-qemu.sh, verify-unsafe.sh): `.kentry`/`.kdata` page-aligned with no other section on their pages, `.kentry` holds exactly the source's entry stubs, `.kdata` statics equal a reviewed allowlist (8) within 32 pages, and `rk_kpti_ring0_fatal` (outside verify-entry-asm's stub set) starts with `cli`, reads only `.kdata` RIP-relative, writes nothing and loads CR3 from such a read before switching; 11 mutants killed. Still trusted: the runtime `highhalf::section` PE/linker-symbol read (checked against the image, not proved), the stack top values (`entry_stack_tops`, unsafe TSS reads), the BIOS/ELF image (checker is UEFI-only), entry/exit asm CR3 handling (verify-entry-asm.py translation validation, not a proof). Update: stack tops derived from Verus `tss_slot` (BSP) / `ap_stack_slots` (APs, RSP0 above #DF, page-aligned ends) recorded in a ledger that `entry_stack_tops` reports; sections checked by Verus `entry_sections_ok` and against the build-time stamp at boot (fatal on mismatch) |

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
| C9 | Run queue block/wake (private futex): no lost wakeup across WAKE_SEQ + `woken_since` | `src/kernel_runq.rs` (kernel/src/runq.rs) | c2e3b17 | Shuttle DFS exhaustive + must-fail mutant | PROVED (bounded) |
| C10 | Cross-CPU signal mailbox (`SigMail`): every posted signal delivered exactly once by park/pause | `src/kernel_sigmail.rs` (kernel/src/sigmail.rs) | ff9f7be | Shuttle DFS exhaustive + must-fail mutant (no take-on-park) | PROVED (bounded) |
| C11 | No starvation: a runnable task's ready-queue position never increases; CPU 0 dispatches the head | kernel `runq::tests::runnable_task_is_never_overtaken` | 4b696eb | every 6-op sequence over 9 ops, 2 CPUs; enqueue-at-front mutant fails | PROVED (bounded); fairness of the timer tick assumed |
| OPEN | IPI kick/idle, frame-allocator lock, snapshot freeze vs running threads | not yet modeled | | | OPEN |
