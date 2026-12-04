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
| H8 | TLB planners: every `plan_*` emits one op; `plan_local_dual` must not emit the same op twice | (proposed) `cost_tlb_local_dual_no_duplicate_op` | - | - | OPEN, FINDING: with CR4.PCIDE=0 `flush_page_local` executes `invlpg va` twice (both planned ops are `Invlpg(va)`). Fix belongs in `tlb.rs` (currently being edited by the TLB lane) |
| H9 | `switch_pml4`: one CR3 write, no flush when PCID tagged | - | - | - | OPEN |
| H10 | IPI count of `flush_page*` == number of CPUs that may cache the root | - | - | - | OPEN, see (c) |

### (2) Kernel guarantees

| # | Guarantee | Harness | Rev | Bounds | Status |
|---|---|---|---|---|---|
| K-a | proportional cost: read/write/open/stat/mmap cost linear in request size, independent of open fds, tenants, workspace size | - | - | - | OPEN. Building blocks: H1-H7 give per-page and per-byte linear costs; still needed: fd-table and dentry lookups as O(1)/O(path) harnesses |
| K-b1 | each user byte copied at most once per call | H7 (HAL half) | | | PARTIAL: HAL proved; per-syscall composition (no bounce buffers) OPEN. Note: `copy_to_user` walks each page twice (CoW pre-break walk + permission walk), linear but 2x |
| K-b2 | each fresh frame zeroed exactly once | H6 + `check-no-double-zero.py` | | | PROVED (HAL) + gated (callers) |
| K-b3 | snapshot freeze/fork/rollback O(1) in data size | - | - | - | OPEN |
| K-c | IPIs only to CPUs that may hold the stale translation, with safety | TLA+ rootset/PCID model (humpback, koala, scorpion) | 5ae0d19 | - | OPEN: root scoping is disabled (`ROOT_SCOPE=false`, 5ae0d19), so shootdowns currently target every user CPU. Needs the TLA+ model + refinement to the `tlb` code before re-enabling |
| K-d | idle tenant causes no periodic kernel work | - | - | - | OPEN, FINDING: the LAPIC timer is armed periodic on every CPU (`trap.rs` `arm_ap_preempt_timer`, LVT bit 17) and never stopped, so an idle CPU takes ticks. Needs one-shot / TSC-deadline arming only when a runnable task or deadline exists, then a harness over the arming decision |
| K-e | work one tenant triggers is charged to it and bounded | - | - | - | OPEN. Existing: frame charging (`alloc_frame_charged`), but table frames (`alloc_table`) and IPIs are not charged |
