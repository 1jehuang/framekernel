# Framekernel x FormLang co-development

Framekernel verification and FormLang (`~/form-lang`) are developed together.
When kernel proof work hits something FormLang cannot express or prove, add it
to the gap log below, implement it in FormLang, then use it in the kernel.

## Loop

1. Kernel work picks a target (a P0-P3 closure item or a HAL leaf).
2. If FormLang lacks a construct, model, or backend feature, log a gap here
   (kernel need, FormLang deliverable, acceptance test in both repos).
3. Implement it in FormLang (experiments in `FormLang/Experiments/` first, no
   `sorry`, no new axioms, `Audit.lean` clean).
4. Integrate in the kernel behind the normal path once the differential check
   and kernel gates (`run-qemu.sh`, `rustc-smp4`, `snapshot_o1`) pass.
   Retire the Rust version and its Miri/Kani harnesses only after that.
5. Update `docs/PROOF-COVERAGE.md` here and `docs/MILESTONES.md` there.

Rust keeps the scheduler, syscall dispatcher and concurrent code until FormLang
has a usable x86-TSO model (FormLang M4).

## Gap log

| # | Kernel need | FormLang deliverable | Status |
|---|---|---|---|
| G1 | HAL leaves without Miri/Kani or rustc trust | x86-64 backend with `compile_correct` against the `X86*` models (M3.1) | `X64.compile_correct`, `encodeAll_dec` and `object_decodes` for the supported subset. Decoder tested against objdump. Open: decoder correctness, ELF writer, `fence` and full ISA. |
| G2 | Link `Sys` leaves into `crates/hal` | Relocatable ELF `.o`, SysV ABI wrapper proof: callee-saved regs and stack preserved (M3.2) | `X64.wrapper_correct` and `wrapper_sysv` cover the SysV wrapper model. `x64obj` emits relocatable ELF objects, linked via G4/G16. Conversion and final linking are not proved. |
| G3 | Verus callers use FormLang theorems | Generated `extern "sysv64"` + Verus `external_body` spec, ledgered `Contract` (M3.3) | Generated SysV declarations (G16). `hal::form_leaf` callers verified against hand-written Verus `external_body` contracts, with mutants. Still need a checked theorem-to-spec translation and word-index shim proof. |
| G4 | Frame copy / frame zero | `bulkCopy`, frame zero as first leaves, `form-leaf` feature, differential test (M3.4-5) | Opt-in on x86-64. `mm::copy_frame` and `zero_frame` use the linked objects. Rust still handles non-frame-length zeroing. UEFI `extern "C"` used the wrong argument registers for SysV and caused a #GP in a linked boot. Not every exit 35 is attributable to this. See G16 and evidence below. |
| G5 | Page-table entry write/clear | Page-table model in `Sys` (M2.5) | Partial: every ordinary `paging.rs` hardware PTE store (walker `ActiveTables`/`TenantTables`, clone `PrivateTables::set`, boot root slots) goes through `paging::store_pte` -> `hal::pte_leaf::pte_set_noflush`. Verus model extended with Lean `allowed` (W, U, SMAP/AC, PKRU) and A/D (`hitOk` D re-walk, walk sets A, permitted write sets D); new lemmas readonly/supervisor/pkey/walk_sets_ad/clear_no_ad/noflush_clean_write_faults, 11 mutants. Local model only. Open: other CPUs, upper-level A bits, XD/SMEP, paging-structure caches and compare-exchange PTE updates (`cas`, `cow_mark`, `leaf_slot`) stay outside the boundary (see G18) |
| G6 | Usercopy with fault recovery | Fault outcome in `Failure.lean`, fixup-table entry in `.o` (M3.7) | Partial: `uc_x64_contract`, ELF `__ex_table` with two PC-relative relocations, fault differential and negative tests for quadword `copy_from_user`. Hand-written leaf, not deployed. Open: byte granularity, faulting stores, page-walk binding, Sys lowering, access and remap preconditions. |
| G7 | Port I/O, MMIO | MMIO/port intrinsics with device specs (M2.1) | FormLang model (`Sys/X86PortMmio`): width/alignment-checked port and MMIO intrinsics, relational versioned device specs, 16550 polled `putc` proved for every allowed world, read/write merging shown unsound. Open: lowering into `Sys`/backend, kernel use |
| G8 | Concurrent writeback, scheduler liveness | x86-TSO with locked RMW (M4) | `Sys/Tso` models store buffers, `mfence` and locked RMW. `Experiments/TsoTicket` proves mutex and fair progress. `TsoWriteback` proves no lost write in its model with negative witnesses. Open: production scheduler and dirty tracking, writeback progress, MCS, multi-bit PTEs (G18), lowering loops and locked operations (G24). |
| G9 | CR0/CR3/CR4, MSRs, `lidt`/`ltr`, `swapgs`, `sti`/`cli`/`hlt`, `invlpg`/`invpcid` (`paging`, `tlb`, `syscall_msr`, `percpu`, `mitigation`, `smp`) | Privileged system-register state in `Sys` with per-instruction specs, ring-0 only | `Sys/X86Ctl` covers CR0/3/4 and MSR operations including CR3/PCID semantics. Remaining privileged instructions, lowering and kernel links open. |
| G10 | Byte and sub-word accesses: `u8` usercopy, DMA buffers, 8/16/32-bit MMIO and descriptors (`uaccess`, `nvme`, `ena`, `e1000`, `mm::write_frame`) | Byte-addressed memory with access widths and alignment; word programs (`bulkCopy`) lowered to 8-byte strides | `ByteMem.lower_sim`, `frameZero8_x64`, `bulkCopy8_x64`, `descW_x64`: 64-bit frame operations and subword `ldw`/`stw` under alignment and range preconditions. Counts are instructions, not cycles. Open: crossing 8-byte cells, RV64 subword support. |
| G11 | Trap/syscall entry stubs and context switch (`global_asm!`/naked fns in `trap`, `syscall`, `context`: `iretq`, `sysretq`, `swapgs`, stack switch) | Non-returning entry/exit procedures over an interrupt frame, with a callee contract that is not SysV | FormLang model (`Sys/X86Trap`): `NR` procedures end in `iretq`/`sysretq` by construction; non-SysV body contract `KBody`; `irq_roundtrip` (all GPRs, RSP/RIP/RFLAGS/CS/SS/GS restored, CPL 3) and `syscall_roundtrip` (never #GP in ring 0) proved; counterexamples: frame clause needed (`sysret_frame_needed`), missing exit `swapgs` leaks kernel GS, CPL-dropping exit is not SysV. Open: IST/NMI/nested entry, link to `Sys`/backend, kernel use |
| G12 | XSAVE/XSAVEC/XRSTOR, FXSAVE (`xstate`, `context`) | Opaque extended-state area of CPUID-determined size, save/restore round-trip spec | FormLang model (`Sys/X86Xsave`): area opaque behind a `Layout` (size per RFBM covers standard and XSAVEC) with two SDM laws incl. init optimization; `roundtrip`, `switch_roundtrip`, frame lemmas proved for every layout; laws satisfiable (`toy`); corruption and misalignment counterexamples. Open: XSAVEOPT/XSAVES, CPUID leaf 0DH execution, kernel use |
| G13 | `rdrand`/`rdseed`, `rdtscp`, `cpuid`, `xgetbv` (`rng`, `cost_profile`, `hwcap`, `lapic`) | Environment-oracle instructions with nondeterministic results and failure/retry outcomes | FormLang model (`Sys/X86Oracle`): SDM-valid worlds, RDRAND/RDSEED failure + bounded retry (`no_retry_bound`: no budget suffices), RDTSCP monotone only under invariant TSC, CPUID-guarded XGETBV never #UDs. Open: per-leaf CPUID contents, backend, kernel use |
| G14 | Device-visible memory ordering: DMA descriptor publish, `sfence`, `clflush`, volatile ring indices (`nvme`, `ena`, `e1000`, `iommu`) | Device as a memory observer: store-to-device visibility and fence semantics (extends G7, precedes G8) | partial (`Sys/X86DeviceObserver`): single-CPU WB/WC/non-snooped publish litmus proved over all runs; WC needs SFENCE, non-snooped DMA needs CLFLUSH, SFENCE alone insufficient. Open: general publish theorem, CLFLUSHOPT/CLWB/MFENCE, multi-CPU, kernel use |
| G15 | Speculation barriers: `lfence`, `verw`, IBPB/flush via MSR (`nospec`, `mitigation`) | Microarchitectural-state effects in the cost/security model, so barrier placement is provable, not just functional no-ops | FormLang model (`Sys/X86Spec`): barriers architecturally erasable (`arch_erase`) yet `ni_exit_verw` proves noninterference for every world with `MD_CLEAR`; leaks without `VERW`, without `MD_CLEAR`, unfenced bounds check, no IBPB; `VERW`/IBPB lower bounds over all programs, placement cost = 1 `VERW` + 1 IBPB (resource counts, not cycles). Open: other channels (RSB, BHI, L1TF), backend and kernel use |
| G16 | Emitted leaf ABI must be checkable by the caller (exit-35 boot: SysV leaf called with MS x64 ABI) | `.o` carries its calling convention (and arity) in a form the kernel build can check, or a generated Rust decl with `extern "sysv64"` (ties to G3) | Implemented: `x64obj` emits `form_frame_abi.rs` from the same symbol descriptions. `hal/build.rs` checks the included copy and both pinned ELF hashes. `verify-form-leaf.py` checks UEFI code bytes plus four rejected mutations. Interface annotations and toolchain remain trusted. |
| G17 | Leaf object format and addressing for UEFI kernels | PE/COFF output (or documented objcopy path) and byte-pointer arguments instead of word indices `addr / 8` over base-0 memory; `frameZero` taking `n` like `bulkCopy` | open (FormLang). Kernel side: `objcopy -O pe-x86-64`, `/ 8` shim, `n == FRAME_WORDS` only for the zero leaf |
| G18 | Lock-free PTE rewrite preserving concurrent hardware A/D updates (`paging` fork CoW `cas`/`cow_mark`, `leaf_slot` CoW break) | Locked `cmpxchg` with the walker as a concurrent A/D writer | Partial: `Experiments/PteCas` (FormLang `b7a54fe`) proves the exact A/D union across finite marking retries on one aligned, live slot under atomic updates. `fork_plan` (kernel `3b2f34ef`) proves both word transforms preserve 0x60. The CAS and retry wiring is linted, not proved. Open: replacement/reuse, generic `cas`, other slot writers, progress and compiler refinement. |
| G19 | Nested trap delivery and delayed debug exceptions | Prove dedicated IST frames cannot overwrite interrupted frames under allowed nesting | open: model delayed #DB after `mov ss` and connect to the kernel entry gate |
| G20 | Session quota conservation | Linear release tokens covering all callers including thaw | open: `pids_flow` and call-site lint cover per-process accounting only |
| G21 | O(1) snapshot/fork/rollback cost (K-b3, P3.4): `CowVfs` freeze clones `Arc`/HAMT roots, cost independent of workspace bytes | Persistent (shared, refcounted) heap structures in `Sys` with a cost theorem that `freeze`/`fork` are constant in the region size, plus write isolation under path copying. Today `Sys/KSnapshot.lean` `freeze`/`fork` are `bulkCopy` with exact cost `6 + 7n`, i.e. O(n): it cannot express or link the kernel's O(1) claim | Partial: `Experiments/SharedSnapshot.lean` proves positive refcounts and `forkUpdate_isolated` with three modelled root operations. No payload edit or final reclamation costs. Not a production VFS or process snapshot bound. |
| G22 | Racy target sets for IPI counting (H10): targets re-read from atomics between scans | `Sys/Tso.lean` loops over a per-CPU array with fresh reads per iteration, and a count theorem `#Ipi = cardinality of positive send-scan reads excluding self`, `<= (rounds)(n-1)`. Kernel has it for n <= 4 (Kani `prove_ipi_count_exact_per_send_scan_under_races`, `prove_ipi_total_bounded_over_rounds_under_races`) | open (needs G8 loops) |
| G23 | Syscall dispatcher no-panic (P3.1): totality of a ~300-arm dispatcher over all args | Totality/no-trap checker for `Stmt` with per-callee `Total` contracts, so a dispatcher can be proved panic-free compositionally rather than by whole-program CBMC (which exceeds 64 GiB) | open |
| G24 | Concurrent loops and locked operations | Lower `Stmt` loops to TSO thread code and recover the `TsoTicket` state machine | open |
| G25 | AP lease completion | Form Sys six-word identity guard | Local Form experiment 891cbac mirrored in RkProofs/FormHandback.lean against the kernel pin. LeaseLifetime composes abstract execution with arbitrary adoption histories. Two scratch registers fit native homes. scripts/verify-root-drain.sh checks native boundary cases. Form 4abacba adds `wrapper_result`, backported at the pin. `LeaseHandback.nativeDecision` proves the modeled x64 RAX verdict at ret, under stack, word and memory correspondence assumptions; `decoded` checks the emitted instructions in the Form decoder. In `LIVE_FORM_LEAF=1`, the same occupied slot sample is checked by Rust and the linked Form guard; disagreement halts the pilot. Rust remains authoritative. `proofs/lean/EmitHandback.lean` emits the bytes checked against `form_handback.S` and EFI `.text` by `scripts/check-form-handback.py`. The serial probe tests the ABI, not scheduler path coverage. CPU selection, synchronized publication, same-lifetime non-reissue, linked placement and hardware correspondence remain open. |

### G25: paired restore boundary

`LeaseMigration.pairedRestore` composes two modeled x64 wrapper runs (root
epoch and assignment serial). If both return 1 and the target process's
lookup succeeds, its PID word matches both sampled owners, the selected CPU
and TID match the record, and neither survives in the remaining lease list.
This assumes a coherent reply PID/TID, the wrapper input contracts, a
reachable record history and a split at the actual selected index. It does
not establish those premises from Rust locks or prove register payloads.

The production Rust helper `paired_words` has Verus postconditions for all
12 argument positions and both decision predicates. This discharges the
shared reply PID/TID requirement at array construction, not the earlier
runqueue sampling or subsequent compiler register placement. Separate
hosted Rust and native SysV checks exercise 46,656 boundary tuples each.

The linked pilot now uses a non-inlined SysV adapter (5d9f6d07). The
local Form experiment SysVDisp8 (b17f0e5), mirrored in the kernel proof
tree, decodes the restricted RDI-relative load sequence. Given a valid
array pointer in RDI and stable, successful word reads, HandbackArgs
proves the six homes required by the native wrapper, including the final
move from RAX to RDI. `ArrayNative.decision` constructs the scratch homes
from the incoming registers and first load, and proves the occupied-slot
verdict in RAX and preservation of RSP and saved registers at the modeled
return, assuming sufficient stack and word bounds. The EFI check matches a unique adapter and its
relative tail jump to the unique emitted body. This is not proof of
caller reachability, stack translation, or hardware decoding. Both the
SMP4 lease guest and the restored two-vCPU worker passed with this adapter;
the previous worker image with the same guard but no adapter was rejected.

The paired caller check pins both stack array offsets, both direct calls,
and both mismatch branches to a common assertion block ending in `ud2`.
The worker image compares the second result to constant zero. It is not
evidence of a successful live lease. The SMP4 gate requires two dynamic
comparisons in the boot copy as well as the live serial marker. These are
compiler-specific byte checks. For the dynamic profile, `StackMov` decodes
all 12 preceding stores. `CallerStack.verdict` derives the modeled RAX
condition from the pre-store registers for each array, assuming stable
reads, the indicated pointer and wrapper bounds. `bounds` proves the two
arrays disjoint and aligned given 160 bytes of aligned stack space. For
Form's direct-map projection, the same execution preserves all twelve
words, the return word and DF. `StackAlias.physical` keeps high RSP and RDI unchanged and
reindexes word memory by HAL's direct-map base minus Form's KBASE.
The gate checks both HAL address constants. Assuming the aligned caller
words are backed below the scratch region, the theorem derives the
verdict and unchanged words through this projection. `StackAlias.arrayRead`
proves that a full Form page walk from a present, writable chain with
supervisor root and matching physical block reads the intended register
word. Concrete chains cover 4 KiB, 2 MiB and 1 GiB leaves. This uses Form's
slot-indexed table view and a fixed physical data snapshot; it does not
establish the live table contents or cached translations. Actual PTE backing,
low identity stacks, intervening writes and register provenance remain open.

The Form experiment `PagedAlias` bypasses the unconditional high-address
shortcut in `xlate` to exercise explicit paging. `StackAlias.afterPair`
proves first-access translation from arbitrary local cache contents after
INVLPG on both endpoints, assuming the same PTE conditions. `splitPage`
exhibits a stale global entry surviving a first-page-only or PCID-only
flush. These are modeled sequences, not a claim the kernel executes those
instructions at handback, nor evidence of remote shootdown completion.

`StackAlias.afterAll` covers the local INVPCID type 2 operation selected
by the HAL all-context plan on capable CPUs. After that operation the
modeled access agrees with a cold walk, including faults for absent guards.
The CR4.PGE fallback and cross-CPU completion are not covered here.

Verus `tlb_ack::lemma_scan_witnesses` derives a completed flush event on
each selected remote CPU after publication and before its individual ACK
observation. The instance sampled at least the requested generation.
In a separate Form model, `StackAlias.afterAllSuffix` shows that such CPU
coverage suffices for cold-equivalent translation across a flush-only trace,
even with repeated events. The correspondence between models, selection
of every relevant CPU, and concurrent refills remain proof obligations.

At `6675b33a` the Rust restore predicate checks the borrowed process PID,
not just the parked-map key, alongside CPU and TID. The four-vCPU guest
exercised the shadow comparison. A failed record search is still a fail-stop
condition, not a recoverable syscall error. The focused gate rejects both a
PID-blind lookup and two guards fed unrelated reply PIDs.

## Pinned invocation and frame pilot (2026-12-13 UTC)

Kernel `43836c08` pins `form-lang` master commit
`673e36768336a47b8ce0d0e8b8cd9280a02cfc70`. `scripts/verify-form-reuse.sh`
checks eight theorems and five negative controls. The old Lean-Rust linkage
suite also passes after repairing the stale legacy RNG projection. The DRBG
reset is required by the extractor, not modeled as infallible entropy.

- `FormFrameBridge.same_bytes` relates `ByteMem.frameZero8` and `KScrub`
  on **every byte**, including exterior memory, for well-formed bytes and
  512 words. The production shim's `word_index` and offset arithmetic are
  Verus-checked. Pointer provenance, exclusive frame ownership, native ABI,
  final linking and the correspondence of the two specifications are not
  established by those arithmetic checks.
- `InvocationReuse.bounded_reuse` composes relocated scrubbed frames and a
  common loaded prefix with a remaining instruction budget. The observations
  are the returned status and byte. `KGuest` is Form wordcode, **not** the
  Linux worker, and the budget is neither cycles nor a billing proof.
- `UpstreamBootCacheLive.tenant_miss_after_loads` covers the last successful
  user miss in the certified paired-image model. It assumes page-table and
  paging-structure-cache soundness. It says nothing about stale hits or the
  actual Framekernel page tables.

Reproduce the opt-in **real worker** pilot from a clean revision:

```sh
LIVE_FORM_LEAF=1 LIVE_TRANSPORT=host LIVE_SMP=2 PEER_WORKER_BIN=/path/to/trusted/jcode \
  scripts/run-qemu-live-worker-revision.sh HEAD
```

On kernel `43836c08`, the C differentials passed 20,000 copies, 2,000
zeros, 20,000 descriptor writes and 4,000 user reads. The exact 116-byte
copy and 117-byte zero functions were present in the booted EFI. Four bad
ABI/object bundles were rejected. The restored worker passed six tools,
stdio MCP, Python/Git/Node, 16 batched reads, cancellation and overlapping
peer checks. This demonstrates compatibility, not per-call tracing or Nitro
acceptance. Default builds still use Rust.

## Integrated evidence (2026-12-12 UTC)

FormLang `62fabaf` and kernel HAL `c9c3015f` are the frame pilot inputs.
The kernel's separate `proofs/lean/lakefile.toml` dependency was then pinned at
`58115ce8`. A green side-door proof is **not** a proof of the new FFI.

- FormLang `lake build`, `lake env lean Audit.lean`, `scripts/x64-dec.sh`
  and `scripts/x64-obj.sh OUT` passed. The four C differentials checked
  20,000 copies, 2,000 zeros, 20,000 descriptor writes and 4,000 user reads
  (1,828 faulting). Both usercopy fixup mutants were rejected.
- Hosted HAL/kernel tests passed (762), plus three HAL tests with real leaves.
  Selected Verus roots: `form_leaf`, `pte_leaf`, `tlb_retire`, `pids_flow`, `fork_plan`.
  `scripts/kani-ipi-count-mutants.sh` checked both bounded harnesses and six
  mutants. These are **not** full Verus or Kani results.
- `bash scripts/verify-lean-link.sh` passed including the snapshot, isolation,
  cost, page-table and side-door checks. The thaw extractor now requires
  `-ENOSYS` for a missing session store. Its mutants reject returning success,
  panicking and consulting a different store. The side-door `rk_snapshot_o1`
  theorem is not a size bound for all of `LiveSnapshot`.
- Release QEMU boot, SMP4 entry and `rustc` SMP4 acceptance passed with
  the feature. `verify-entry-asm.py` checked 40 contracts across 681 paths.
  This is not Nitro hardware evidence. P0 through P3 remain open.

Reproduce the linked-image checks from the kernel root with Lean on `PATH`:

```sh
export FEATURES=hal/form-leaf RELEASE=1
scripts/run-qemu.sh
scripts/run-qemu-smp4-entry.sh
scripts/run-qemu-rustc-smp4.sh
python3 scripts/verify-form-leaf.py
python3 scripts/verify-entry-asm.py
python3 scripts/verify-entry-asm.py --selftest
```

For a prebuilt bundle, set `RK_FORM_LEAF_DIR` to the directory emitted by
`x64-obj.sh` and pass `--objects "$RK_FORM_LEAF_DIR"` to the image check.
It must contain both ELF files and the generated Rust declarations. A failed
generator or mismatch is a build error, not permission to use the Rust fallback.

### Stack cache refill after full invalidation

`StackAlias.cachedStack` starts with a supervisor writable stack walk and a
physical address below 2^52. After the modeled type-2 INVPCID and a write
translation, it carries the actual Form miss result (including A/D updates)
through any list of other-VPN data translations. A subsequent read or write
of the original address returns the original physical address with zero walk
loads, unchanged TLB and unchanged memory. This covers global and PCID-local
fills. It models translations, not payload stores, eviction, root changes,
concurrent page-table edits or the CR4 fallback. `verify-root-drain.sh` rejects
loss of the fill and weakening VPN separation to byte-address inequality.

`StackPublish.lean` interleaves atomic table publications, per-CPU flushes
and Form translations over one shared table image. `Publish.fresh` proves
the first local translation after a post-publication flush agrees with the
current cold walk, allowing arbitrary peer translations and A/D updates.
`staleAfterPeer` fills a global 1 GiB mapping, removes its leaf and shows
that flushing only the peer leaves a stale writable hit on the original CPU.
The model does not split walks into racing loads or derive flush credit from
production acknowledgements. The credit is a proof monitor, not a HAL field.

`StackAck.lean` consumes the shape of `tlb_ack::lemma_scan_witnesses`:
each selected CPU has a flush transition with a sufficient sampled generation
before its own observation cut. It projects these indices through erased
read/ACK events and derives cold-walk agreement from the last local flush,
assuming no publication or local translation after that flush. Peer
translations can continue. The Verus and Lean gates run together, but the
mapping from actual responder execution to this shared trace is still a
refinement obligation; no automatic Verus-to-Lean extraction is claimed.

On the Rust side, `tlb_ack::respond` now verifies the per-instance hook
sequence `Sample(g), Flush, Ack(cpu, g)`. The executable `wants_ipi` proves
that an unrestricted broadcast selects exactly the online CPUs before
self-exclusion. For narrower scopes, skipping an online CPU requires a
possible negative callback result for an enabled filter. Callback contracts
are not snapshots: this does not establish stable membership while CPUs
migrate between roots. The source gate checks the actual CPU indices, root,
user scope and SeqCst loads; a host test checks lazy evaluation order across
all 32 Boolean combinations.

`rootset_note::lemma_scan_reentry` uses one owner history for a remote
negative scan and later root-cache membership. If a tenant root was cached
at the initial overflow check (an event boundary) and again at the end,
there must have been a retiring prune, a new `Begin` for that root and a
`Load`, in that order. The root is advertised but not cached immediately
before the witnessed load. Slot observations may overlap partial prune
writes. For an overflow read inside a prune, `lemma_mid_prune_overflow`
separately supplies a later retirement index to `lemma_recache_in_trace`.
This is root-level bookkeeping: it does not say that a new hardware walk
observes the new PTE or rule out an older walk completing after the flush.

`DelayedFill.lean` mirrors the local Form experiment at `c31068b` without
changing the dependency pin. It splits TLB insertion from walk evaluation
and proves that immediate insertion produces the `xmiss` TLB. It does not
split individual PTE reads or delay A/D writes. `StackDelayed.lateGlobal`
(theorem `StackAlias.Publish.lateGlobal`) demonstrates that unchecked late
insertion restores a writable global mapping after removal and a full flush.
`ackCancels` proves that this insertion is inert under an explicit assumption:
completion on the issuing CPU checks a nonwrapping local invalidation epoch.
This ghost clock specifies cancellation, not a hardware implementation or
a kernel counter. The experiment does not establish the assumption on x86.

`SplitWalk.lean` mirrors local Form experiment `cee0f73`. An arbitrary
memory transformation may occur before each paging level. Each slot read
and its accessed-bit update remain indivisible. If the visited slots agree
with a reference walk including its own accessed-bit writes, the returned
leaf and number of reads agree, not necessarily the whole memory image.
`StackRace.lean` applies this to stack translations and shows why endpoint
checks alone are insufficient: an old parent read followed by a read of a
repurposed child yields a writable leaf even though the initial, detached
and final coherent walks all fault. This is a model witness, not evidence
that the kernel reuses a table while an old walk can still reference it.

`WalkDrain.lean` mirrors Form experiment `4c44cf0`. `TableDrain.lean`
tracks one detached child per proof, permitting cached routes to start
new walks even after unlink. `batchQuiescent` uses an initiator flush and
per-target responder witnesses to derive zero pending references and no
cached route on every exposed CPU. It permits arbitrary detached starts
and finishes between transitions and after the last observation. It assumes
all exposed remote CPUs are covered, no in-memory parent route is restored,
and a full invalidation finishes or cancels pending references (including
A/D writes) as well as clearing cached routes. This is a sufficient hardware
contract, not a proof that hardware or the production coverage predicate
satisfies it. The Rust queue proof separately enforces the release gate.

`TableCoverage.lean` specializes the drain theorem to unrestricted table
shootdowns. Both whole-tree and deferred table release use `flush_all_cpus()`;
leaf-only requests keep their narrower scopes. Enrollment extends the scan
bound and publishes ONLINE with SeqCst operations, and the initiator reads
both with SeqCst. `Enrollment.reuse` derives coverage for already registered
CPUs despite independently sampled bounds and bits, assuming no offlining
or slot reuse. CPUs with old cached routes or pending references must have
registered before detachment. Later joiners must initially be safe. Actual
hardware drain, no reattachment, and projection of successful acknowledgements
onto the responder trace remain premises. Wider broadcasts can increase
latency; timeout still prevents table release.
