# P0: Memory and Privilege Isolation Verification

## Scope and decision

Assessment date: **2026-12-01**. Source inspected at revision
`8941ae5d7e035f2b633f878b50254c6dc60bd96e`, including the working checkout.
Paging, syscall and Linux ABI changes are concurrent work. Function names below
identify obligations, not a certification of future revisions.

**P0 is not formally verified and is not a production multi-tenant acceptance
pass.** Existing proofs establish selected helper properties and small bounded
execution cases. They do not establish soundness of all safe HAL entry points,
actual four-level address-space isolation, privilege transitions, fault recovery,
concurrent frame reuse or DMA isolation. A test pass is not a proof, and a proof
of a model is not automatically a proof of its implementation.

This document refines the target in `docs/ARCHITECTURE.md` sections 3 and 5.1.
It does not weaken those invariants or authorize exposing the current system to
mutually distrustful tenants. Read-only sharing and serialized single-CPU fork
are different contracts from unrestricted concurrent multi-tenant execution.

## Evidence and status vocabulary

- **Implementation helper harness:** invokes a production pure helper. Only its
  asserted property is covered, with the harness assumptions and bounds.
- **Bounded implementation harness:** invokes production stateful code over a
  restricted initial state and finite operation history.
- **Abstract/model harness:** checks copied arithmetic or a separate model.
  Implementation refinement is still required.
- **Test only:** representative executable regression coverage, not exhaustive
  proof. Bare-metal-only code is not exercised by hosted fallback tests.
- **Missing:** no implementation-connected proof of the stated obligation was
  found in the inspected proof sources.

The coordinator's preceding assessment recorded successful Kani runs of **21/21
HAL** and **8/8 kernel** harnesses, with a warning that concurrency constructs
are treated sequentially. Those runs establish the assertions in those
harnesses at their tested revision. They are **not a fresh proof run of this
working checkout**. Re-run after implementation changes and retain the exact
revision, tool versions, commands, assumptions, unwinding results and logs.

`crates/hal/src/proofs.rs` and `crates/kernel/src/proofs.rs` contain the baseline
harnesses inventoried below. New adjacent harness files in concurrent work need
separate review and execution evidence before updating that baseline. No Verus
implementation proofs were found. The
`@proves_module:<name>` tags in `scripts/verify-unsafe.sh` are an inventory check,
not proof coverage of every unsafe operation in a module. The gate's former
"100% verified" message has been replaced with an inventory/harness pass message
and an explicit warning that P0 and whole-module soundness remain unproved.

### Harness cleanup (2026-12-01)

Harnesses that did not call production code were removed rather than counted:

- HAL: `prove_page_table_indices_in_bounds`, `prove_pci_device_classification_soundness`,
  `prove_acpi_madt_entry_cursor_bounds`, `prove_com1_port_bounds_and_qemu_exit_code`,
  `prove_nvme_ring_index_and_phase_wrap`, `prove_rng_splitmix64_bijection`,
  `prove_smp_trampoline_sipi_vector_bounds`, `prove_syscall_star_msr_privilege_selectors`,
  `prove_trap_idt_entry_encoding_and_ist_bounds` and the misleadingly named
  `prove_4level_page_table_isolation_and_wx` (a 4-entry array model, not page tables).
  These checked constants or copied arithmetic. Production NVMe ring, ENA and
  STAR/GDT harnesses already exist in `nvme.rs`, `ena.rs` and `privilege.rs`.
- Kernel: quota, clock-resync and SMT-pairing harnesses (copied arithmetic or
  tautologies), an IPv4 checksum determinism check, an ELF harness that only
  tried an all-zero buffer, and a VFS "containment" harness that never called
  `normalize_path` and asserted a variable it always set to `false`.

Replacements that exercise production code:

- `acpi::proofs::prove_madt_parser_panic_free_and_bounded`: the MADT walk is now
  the safe slice parser `acpi::parse_madt_bytes`; arbitrary firmware bytes are
  panic-free and record at most one CPU per 8 entry bytes.

Writing an ELF harness exposed a real bug in `elf::parse_interp`: a hostile
`e_phoff` near `usize::MAX` overflowed `off + 56` and panicked the kernel. It is
fixed with `checked_add` and covered by a regression unit test.

Attempted and not yet tractable (each timed out after 15 to 25 min in CBMC, so
they were not committed and the properties remain covered by tests only):

- production `elf::parse_interp` panic-freedom on arbitrary 64-byte images;
- production `CowVfs::normalize_path` root containment (String/`split` cost);
- production `CoreScheduler::schedule_core_pair` SMT tenant pairing (`BTreeMap`
  needs unwind >= 12). Both are better targets for Verus or for refactoring the
  decision logic into small pure functions.

`scripts/verify-unsafe.sh` now requires every unsafe HAL module to have either a
production-connected `@proves_module` harness or an explicit entry in
`scripts/unsafe-proof-ledger.txt`. Currently 9/16 have harnesses and 7
(`e1000`, `lib`, `pci`, `rng`, `smp`, `syscall`, `trap`) are listed as unproved.

## What the baseline proofs actually establish

### Instruction-scoped usercopy fault recovery

On December 2, 2026, two additional Kani harnesses in
`crates/hal/src/pt_core.rs` (module `fault`) passed against the exact classifier used by the
real #PF handler:

- `fixup_decision_exact_contract`: arbitrary instruction/recovery metadata, RIP,
  CS, error code and fault address produce exactly the specified allow/deny result.
- `fixup_cannot_redirect_other_faults_or_choose_user_target`: with trusted fixed
  metadata, successful recovery returns only that fixed target for a matching
  kernel copy instruction and an ordinary user-address read/write data fault.

The classifier rejects mismatched instruction addresses or direction, non-kernel
CS privilege, invalid site metadata, addresses outside the user range, and all
error bits other than present/write. It does not prove the assembly implementation
or establish that arbitrary metadata points into kernel text. Actual metadata is
private and derived from linker-resolved naked-function addresses, not user input.
No mutable per-CPU/global fixup slot is introduced. Recovery precedes process
callbacks so an expected copy fault does not recursively acquire their locks.

Focused commands:

```sh
cargo kani -p hal --harness 'uaccess::fault::proofs::'
justrust check -p hal
justrust test -p hal
```

Hosted tests passed, including two new policy tests. An isolated UEFI/QEMU KVM boot
exited 33 and required the marker
`P0 usercopy fault fixup: protected/absent/partial-copy EFAULT passed`.
The private guest regression deliberately bypasses permission prevalidation to
force actual write-protection and absent-page faults, verifies that the kernel
continues with `-EFAULT`, and checks prefix-copy behavior in both directions
across a mapped/unmapped page boundary. Normal public entry-point permission
regressions also still pass. These are actual trap/copy integration tests, not
an assembly proof, concurrency proof or AWS `.metal` acceptance. Kernel buffer
lifetimes, physical aliasing, mapping ownership/stability and trap restoration
under arbitrary nesting remain P0 obligations. Public APIs document that a
recoverable mid-copy fault can leave a copied prefix.

The final complete `verify-unsafe.sh` / hosted check+test command exited zero in
147 seconds: **32/32 HAL and 8/8 kernel Kani harnesses**, then **32 HAL and 44
kernel library tests**. Full local output:
`/tmp/jcode-bg-tasks/098887o0ck.output`. Hosted library-test reports:
`20261201-162725112-2874757` (HAL) and `20261201-162725401-2874795` (kernel).
Both debug and optimized release UEFI boots exited 33 with the required fault
marker. Logs are `serial.log` and `serial-release.log` under
`/home/jeremy/.jcode/scratch/p0-usercopy-guest/`. The existing deprecated atomic
warning in `syscall.rs` remains outside this increment.

### Complete-span prevalidation traversal

`validate_copy_span` is now the same generic page-iteration/early-return loop
used by the guest, hosted tests and Kani, with a supplied per-page permission
decision. Two additional production-connected harnesses passed:

- `prove_span_traversal_visits_all_pages_or_first_denial` quantifies over arbitrary
  valid start addresses, lengths 1..8192 bytes and three arbitrary page decisions.
  At every alignment (up to three pages) it checks exact ordered visits, no
  out-of-span page access, all-page success, and stopping at the first denial.
  Unwind 4 includes loop termination assertions, not a disabled bound check.
- `prove_invalid_span_never_calls_permission_reader` covers arbitrary `u64` start
  addresses and `usize` lengths that are empty or invalid. It proves `-EFAULT`
  before any permission callback. Public empty-copy entry points intentionally
  return success before calling this nonempty-span helper.

Two hosted regressions cover page-edge visits, each possible denial position,
last-user-byte behavior, overflow and invalid-span rejection without reader calls.
The bounded traversal proof does **not** establish arbitrary-length loop induction,
the raw entry reader's validity, immutable permissions, mapping lifetimes or
composition with the assembly copy under concurrent mutation. The separate
four-level walker contract still supplies the per-page policy proof.

### Private context boundary and actual stack preparation

The former safe public arbitrary-stack constructor/switch and forgeable/clonable
register image are no longer public. Only the fixed-stack `selftest` remains safe
and exported. Its nonblocking atomic guard rejects concurrent/reentrant calls,
uses raw context pointers rather than references crossing suspension, and retains
private pinned static storage. This is **not** a public scheduler implementation.

The first-entry return slot was corrected from aligned-top minus 8 to aligned-top
minus 16: the switch's `ret` consumes 8 bytes, so the actual SysV entry RSP is now
8 modulo 16. The old arithmetic-only harness had incorrectly tested the *saved*
RSP as though it were the *post-ret entry* RSP. It has been removed rather than
retained as misleading evidence. Three replacement Kani harnesses passed:

- `prove_context_register_layout_matches_assembly` checks the actual `repr(C)`
  register image's size, alignment and every assembly-accessed offset. The same
  facts are enforced by compile-time assertions in ordinary builds.
- `prove_production_return_slot_bounds_and_alignment` checks the exact production
  helper on arbitrary `usize` base/length, including overflow, underflow and the
  post-ret alignment contract.
- `prove_actual_stack_frame_preparation` calls the real constructor on a 128-byte
  subslice of a 160-byte backing array with arbitrary fill, alignment shift and
  observed byte. It checks only the correct return-slot bytes changed, untouched
  guard bytes, the saved RSP and zeroed callee-saved registers. Unwind 10 covers
  the 8-byte preparation, not actual execution on this small test stack.

Four hosted context tests and two negative compile-fail doctests passed. The
selftest guard test executes actual host context switches after rejecting reentry.
Naked assembly semantics, atomic concurrency reasoning, interrupt/preemption
state, arbitrary stack usage, cross-CPU migration and scheduler lifetimes remain
unproved. Those limitations are not erased by correct layout/preparation.

### Ordinary 4K mapping admission and leaf encoding

`map_4k` now calls production `checked_leaf_4k` before any page-table access or
mutation. It rejects noncanonical/unaligned virtual addresses, zero/unaligned or
out-of-52-bit physical encodings, unsupported flags, W^X violations and USER
mappings outside the supported user range. Allowed flags are only P/W/U/NX, so
raw `PageFlags` cannot inject address, global, huge/PAT, protection-key or other
unsupported bits. The final leaf uses the checked encoding, not unchecked flags.
`translate` and `unmap_4k` also reject noncanonical aliases before walking tables.

Two Kani harnesses passed on arbitrary `u64` virtual address, physical address and
flag bits: `prove_leaf_admission_exact_contract` and
`prove_leaf_flags_cannot_change_physical_address`. They establish the exact
software admission/encoding policy, not hardware table mutation or ownership.
Hosted tests cover injected address bits, unsupported flags, malformed physical
addresses, canonical boundaries and the last valid user page. The guest test
submits malformed requests against a live leaf and checks that they fail without
changing it, including noncanonical translate/unmap aliases.

The fixed 52-bit format bound does not establish the CPU's actual MAXPHYADDR,
firmware RAM reservations or physical provenance. Forged live frames, aliasing,
leaf replacement, shared ancestors, NX/WP state and TLB lifetime still need their
own implementation-connected proofs. This admission policy is not P0 isolation.

### Combined traversal, context and mapping integration evidence

The full verification gate plus hosted check/tests completed with exit zero in
162 seconds on December 2, 2026: **38/38 HAL and 8/8 kernel Kani harnesses**, then
**42 HAL tests/doctests and 44 kernel library tests**. This replaces one misleading
baseline context model harness with three actual layout/preparation harnesses and
adds two span-traversal plus two mapping-admission harnesses. The unsafe-module
inventory remains 14 tagged modules, explicitly not whole-module certification.
Full output: `/tmp/jcode-bg-tasks/66839108ap.output`.

Both debug and release UEFI/QEMU KVM boots exited 33, including actual context
switches and required usercopy-fault and malformed-mapping serial markers.
After the touched raw-pointer lint cleanup, hosted checks/tests, all five affected
context/mapping Kani harnesses and the optimized guest boot passed again. Logs:
`/tmp/jcode-bg-tasks/884782b81n.output` and
`/home/jeremy/.jcode/scratch/p0-usercopy-guest/serial-final-release.log`.
Debug guest evidence is `serial-final-debug.log` in the same scratch directory.
Hosted Clippy exits zero, but pre-existing ENA, allocator and syscall-action lints
remain. The existing UEFI atomic deprecation warning also remains. No AWS
`.metal` acceptance or whole-P0 certification is claimed.

### Privilege-transition admission (December 2, 2026)

Fixed a privilege-escalation class: `SyscallAction::SwitchThread` previously
copied kernel-held (partly user-restorable) RIP, RFLAGS and FS.base directly
into `sysretq`/`wrmsr`. A noncanonical RIP makes `sysretq` #GP in Ring 0 while
RSP is already the user stack (Intel SYSRET erratum), a noncanonical FS.base
#GPs the WRMSR, and an unmasked RFLAGS image could set IOPL=3 (user port I/O),
clear IF, or set NT/VM/RF. `enter_user_mode` also passed unchecked RIP/RSP to
`iretq`, and the safe `write_fs_base` accepted any value.

New `crates/hal/src/privilege.rs` (no `unsafe`) is now the single source of the
GDT template, selectors, `IA32_STAR`, `IA32_FMASK` (now also clearing TF/DF/AC/NT
on entry) and the user-return policy. `trap.rs` and `syscall.rs` consume these
values. Every `SwitchThread` return goes through `checked_return_state`
(RIP and FS.base `< USER_MAX`, RSP `<= USER_MAX`, sanitized RFLAGS); rejection
terminates the task with status 139 instead of executing the return. Ordinary
syscall returns sanitize R11. `enter_user_mode` returns `-EFAULT` before Ring 3
entry on a rejected RIP/RSP. `write_fs_base` now returns `bool` and refuses
non-user addresses without touching the MSR.

Three Kani harnesses passed (`cargo kani -p hal --lib --harness 'privilege::proofs::'`):

- `prove_star_gdt_privilege_levels`: production `STAR` decodes to `syscall`
  CS/SS that index DPL0 present 64-bit code/data in production `GDT_TEMPLATE`, and
  `sysretq` CS/SS (RPL3) index DPL3 64-bit code/data. FMASK clears IF and AC.
- `prove_rflags_sanitization_exact`: for arbitrary `u64` RFLAGS, IOPL=0, IF and
  bit 1 set, NT/VM/RF/VIF/VIP and reserved bits clear, user-controllable bits
  preserved exactly, idempotent.
- `prove_return_state_admission_exact`: for arbitrary RIP/RFLAGS/RSP/FS.base,
  admission holds exactly under the stated policy, and admitted RIP/FS.base are
  canonical lower-half with RIP+4096 still canonical.

Compile-time assertions repeat the selector facts in ordinary builds. Two hosted
tests cover boundary values (29 HAL lib tests pass). A KVM UEFI/QEMU boot of the
patched image exited 33 (`~/.jcode/scratch/p0-priv/serial.log`), exercising
threaded `SwitchThread` workloads and nested exec.

Not proved: (the assembly consuming these values is now translation-validated,
see "Entry/exit machine code"), the IDT gate/IST encoding, `iretq` paths from trap handlers, signal-frame
restore in the kernel crate (it reaches the HAL only through `SwitchThread`, which
is now checked), GS/debug-register/XSAVE scrubbing, per-CPU state, and
NMI/#MC/#DB-on-entry hazards. No AWS `.metal` run.

### First implementation-connected increment: usercopy permission decisions

Six new harnesses in `crates/hal/src/uaccess_proofs.rs` passed under Kani 0.68.0 /
CBMC 6.11.0 on December 2, 2026:

- `prove_user_range_exact_contract`: exact lower/upper bounds and overflow policy.
- `prove_validated_pages_cover_every_requested_byte`: nonempty range construction,
  aligned endpoint pages and containment of an arbitrary requested byte.
- `prove_permission_walk_matches_four_level_contract`: production walk matches an
  unrolled P/U/W contract for arbitrary four-entry traces, read/write choice and
  user addresses, including 1 GiB/2 MiB leaves and level-1 PAT handling.
- `prove_permission_walk_rejects_invalid_roots_and_addresses_without_reading`.
- `prove_permission_walk_rejects_missing_reader_entry`.
- `prove_permission_walk_enforces_each_ancestor_permission`.

The guest and harnesses call the same generic permission-walk function with
different entry readers. The proofs do **not** cover the raw hardware reader,
physical ownership, reserved-bit validity, table lifetimes, page-loop execution
for arbitrary-length copies, final copy instructions, fault recovery or concurrent
mutation. The synthetic reader supplies arbitrary entry traces, not a verified
physical-memory model. Four finite walk levels are fully unrolled with unwind 6.

Validation commands:

```sh
cargo kani -p hal --lib --harness 'uaccess::proofs::' --output-format terse
justrust check -p hal
justrust test -p hal --lib
```

Hosted validation passed 27 HAL tests, including four new permission/range tests.
An isolated UEFI/QEMU KVM boot exited with the pass status (33), executing the real
usercopy entry points against read-only, supervisor-only, writable and cross-page
unmapped mappings. This is guest integration evidence, not AWS `.metal` acceptance
or a proof of the full usercopy operation. The cross-target build reported an
existing deprecated `AtomicUsize::fetch_update` use in `syscall.rs`.
Strict hosted Clippy was also attempted; it remains blocked by pre-existing HAL
lints outside this increment (including context-reference style, heap style,
missing ENA `Default` and the large syscall-action enum). These are not hidden by a lint suppression.

| Area | Connection and exact scope | Still unproved |
| --- | --- | --- |
| User range | Production `is_valid_user_range` on symbolic address/length, asserting checked end and an upper boundary of `0x0000_8000_0000_0000` | The harness does not assert the current tighter `USER_MAX` or `USER_MIN`, zero-length copy semantics, page permissions, actual copying or fault recovery |
| W^X | Four flag presets, plus production `is_wx_violation` on arbitrary flag bits | Enforcement on every map/protect/ELF/fork path, effective ancestor permissions, aliases and hardware NX/WP state |
| Page indices | Production four index helpers return values below 512 | Valid backing memory, table ownership, canonical addresses or safe table walks |
| Page-table isolation | Two independent **four-entry local arrays**, plus index and flag helpers | Does not call `create_user_pml4`, `map_4k`, clone/destroy, switch CR3 or model actual shared subtrees/TLBs |
| Frame allocator | Production allocator on one region of 2 to 6 pages: allocate twice, free once, allocate once; separate contiguous allocation of 1 to 4 pages from six pages | Arbitrary histories, duplicate/foreign frees, region overlap, reservations, exhaustion, ownership, zeroing and concurrency |
| Heap | Production `LockedHeap`: 256-byte aligned backing buffer, two allocations of 16 or 32 bytes at alignment 8, then frees | General layouts, fragmentation, arbitrary histories, invalid API use, reinitialization and concurrency |
| Spinlock | Production sequential lock/read/mutate/unlock over one value | Concurrent exclusion, memory-order correctness, interrupt re-entry or deadlock freedom |
| Syscall / context / trap | Superseded for STAR/GDT/return admission by `privilege.rs` proofs. Baseline: local STAR selector arithmetic, local initial-stack arithmetic and local IDT encode/decode arithmetic | Actual constructors, installed descriptors, assembly, user-return validation or stack lifetimes |
| PCI / IOMMU | Production PCI classification exclusivity, exact DMAR/IVRS signature recognition, panic-free bounded DMAR parsing, exclusive DMA frame ledger, context-entry/source-id encoding, and domain confinement of the production VT-d second-level table builder/walker (two domains, two arbitrary map attempts, 3-level model memory) | Hardware MMIO/invalidation protocol, IOTLB coherence, AMD-Vi, interrupt remapping, ATS/PASID, RMRR policy and `.metal` acceptance |
| ENA | Production ring-state helper over four push/pop choices; rejected-device probe path; local admin-capability arithmetic | General wraparound histories, valid-device MMIO, DMA descriptors/buffers and external networking |
| NVMe / SMP / UART | Local queue-index/phase arithmetic, fixed trampoline vector arithmetic, port and exit-code arithmetic | Production driver/startup assembly, device ownership, MMIO/DMA or AP synchronization |
| HAL RNG | Local SplitMix64 arithmetic identities | Entropy quality, production RNG correspondence or cryptographic unpredictability |

### Second increment: allocator reclamation and boot-region normalization

The production allocator now rejects misaligned, never-issued, foreign-range and
already-recycled addresses without decrementing accounting. Boot-map ranges are
overflow-checked, page-aligned, sorted and unioned before allocation so overlapping
descriptors do not issue the same frame twice. A corrupt region count is clamped
to the boot-map array size. This validates metadata, not firmware's claim that a
range is actually usable and does not overlap live kernel/firmware objects.

When the fixed recycle stack is full, reclamation retains allocated accounting
and does not forget the address by decrementing its charge. Because public
`dealloc_frame` still returns no status, callers that do not retry can permanently
lose this capacity. This was already a finite-recycle-storage limitation; it is
not a complete reclamation design. Reclamation also scans recorded regions and
recycled entries rather than providing a constant-time free guarantee.

Three adjacent `mm_proofs.rs` harnesses exercise production code:

- Four symbolic allocate/contiguous-allocate/free operations over two frames,
  comparing address state and accounting against a reference live set; free
  addresses range over all `u64`. This is **address state**, not handle ownership.
- Two length-two-page boot descriptors, each starting at page zero or one of a
  three-page window, including duplicate/overlapping/reversed order cases.
- Full recycle stack plus one retained frame, then pop/retry/duplicate-return
  checks using the Kani capacity of 16, not production capacity 4096.

All three passed again in a **completed** full-gate run. Earlier exploratory runs
were canceled after excessive solver memory use; those were not reported as
full-suite passes. The original allocation/reuse harness keeps its same
2–6-frame input domain with a smaller checked unwind bound of six; unwinding
assertions remain enabled. Its final run passed in approximately 51 seconds.

Hosted integration passed 30 HAL tests and 44 kernel tests. A QEMU KVM boot with
both allocator and usercopy changes passed, including frame reuse/clone tests and
the mandatory P0 usercopy regression marker. Full P0 ownership remains missing:
`PhysFrame` is still public and `Copy`, so a stale or forged handle naming a
currently allocated address is indistinguishable from its legitimate owner.
Safe APIs for frame writes, mapping and root switching still need an enforceable
capability/lifetime design, not just these reclamation checks.

### Kernel-heap frame reservation (December 2, 2026)

The first physical state is now enforced: the boot kernel heap. `mm::init` is
one-shot (later calls return `(0, 0)` without touching the allocator or heap).
The heap is carved by `FrameAllocator::reserve_contiguous`, which is valid only
before any ordinary allocation and moves the region's issued-range start past
the reservation, so forged handles naming heap frames are never reclaimable or
reissued. Immutable heap bounds are published once; `zero_frame`, `write_frame`
(also rejecting misaligned frames) and the ordinary `map_4k` refuse any frame
overlapping them.

Evidence: Kani `reserved_frames_never_reclaimed_or_reissued` (arbitrary forged
address in a two-frame reservation, subsequent allocations, boot-only reservation)
and `page_overlap_predicate_exact` (arbitrary 64-bit address/range); hosted
edge tests; and a guest regression (`heap_guard_selftest`) that forges a handle
to a live page-aligned `Box` and checks zero/write/dealloc/map/re-init leave its
sentinel, frame statistics and the target mapping unchanged.

Scope: only the heap is classified. Kernel image, page tables, stacks, firmware
and MMIO ranges, and live tenant frames remain forgeable through the same APIs.

### ENA control-plane DMA/MMIO capabilities (December 2, 2026)

Before this change safe code could write any physical address: the public
`submit_admin_cmd(info, aq_phys, ..)` stored 64 bytes at an arbitrary `aq_phys`,
`init_admin_queues` and the `create_cq`/`create_sq` submissions pointed the
device's DMA engine at arbitrary integers, `EnaInfo.bar0` and `EnaIoRing.bar0`
were mutable public MMIO bases, doorbell offsets were unchecked, and
`EnaIoRing::ring_doorbell` divided by a caller-chosen zero depth.

Now `EnaInfo` carries a private MMIO base set only by `probe` (`bar0` is
informational). No safe API takes a physical DMA or MMIO address: `hal::ena::Ena`
(the real TX/RX data path) allocates, zeroes and permanently owns its readless-MMIO,
AQ/ACQ/AENQ, TX/RX SQ/CQ and packet-buffer frames (never freed because no
device-quiesce proof exists yet; `Ena` is not `Clone`). Admin submission is private.
Device-reported SQ doorbell offsets must pass `doorbell_offset_admitted` (4-byte
aligned, `0x1000..ENA_DOORBELL_WINDOW`) or init fails; inadmissible optional CQ head
doorbells are ignored. RX completions select a buffer only if `req_id < depth`.

Evidence: Kani `prove_ena_admin_slot_in_frame`, `prove_ena_io_slot_in_frame`,
`prove_ena_doorbell_admission` and `prove_ena_rx_buf_index_bounded` (symbolic,
production functions), plus the existing ENA ring/probe harnesses; hosted tests
exhaust every `u16` counter for slot bounds, reject control-register and
out-of-window doorbells, and drive a simulated device through >20 TX/RX ring wraps.

Scope: this removes safe arbitrary-write and arbitrary-DMA-target paths from
the ENA control plane only. TX/RX descriptor encoders (`EnaTxDesc::new`,
`EnaRxDesc::new`) remain pure encoders of raw addresses (not yet submitted by
any path), NVMe and e1000 are unchanged, the BAR itself is trusted from PCI
enumeration, and no IOMMU domain confines the device. P0.6 remains open.

### NVMe doorbell and queue-slot admission (December 2, 2026)

The NVMe driver already keeps its SQ/CQ/data frames private. Its doorbell
address was computed from the device-reported CAP.DSTRD with no bound, so a
malicious or buggy controller could steer MMIO writes up to ~0x41000 past BAR0.
`nvme_doorbell_offset` now rejects DSTRD > 15 and any doorbell outside
`0x1000..NVME_DOORBELL_WINDOW`; `NvmeController::init` fails closed before
enabling the controller, and every submit/completion uses it. SQ/CQ slot
addresses go through `nvme_sq_slot_offset`/`nvme_cq_slot_offset`.

Evidence: Kani `prove_nvme_doorbell_in_window` (symbolic qid, DSTRD, direction)
and `prove_nvme_queue_slots_in_frame` succeed; hosted test exhausts all `u16`
cursors; `hal` checks for `x86_64-unknown-uefi`. Scope: BAR size itself is
trusted from enumeration and no IOMMU confines the device.

### PhysFrame construction capability (December 2, 2026)

`PhysFrame` now has a private `_cap` field and only `pub(crate)` constructors
(`from_raw`, `new`), so code outside `hal` can no longer forge a frame handle by
struct literal or `PhysFrame::new`. Kernel crates obtain frames only from HAL
APIs that issued them (allocator, tenant arena via the allocator).

Evidence: `compile_fail` doctests on `PhysFrame` (struct literal and `new` from
another crate), Kani `phys_frame_new_admits_exactly_aligned` plus the existing
allocator harnesses re-run successfully, hosted tests, and a passing QEMU boot.

Residual (not closed): `addr` is still a public mutable field and `PhysFrame`
is `Copy`, so safe code can still retarget (`f.addr = x`) or duplicate a handle
it legitimately holds. Making `addr` private needs three read sites in
`crates/kernel/src/lib.rs` switched to an accessor; removing `Copy` (linear
ownership) needs arena, paging and `linux_abi.rs` redesign.

### Completed integration evidence (December 2, 2026)

```sh
cargo fmt --all
./scripts/verify-unsafe.sh
justrust check -p hal
justrust test -p hal --lib
justrust test -p kernel --lib
```

The combined command completed with exit zero in 165 seconds: **30/30 HAL Kani
harnesses and 8/8 kernel Kani harnesses**, followed by 30 HAL and 44 kernel hosted
unit tests. The HAL count includes the baseline 21, six usercopy harnesses and
three allocator harnesses. The inventory links 14 unsafe-containing modules to
tags, not to complete soundness proofs. Kani's concurrency warning remains a
limitation, not a suppressed check. Local full-run output is retained at
`/tmp/jcode-bg-tasks/492019ckc8.output`; hosted test reports are
`20261201-161731847-2858212` (HAL) and `20261201-161734362-2858531` (kernel).

The final isolated QEMU KVM run also exited with pass status 33 and required the
`P0 usercopy regression: RO/supervisor rejection + RW copy + cross-page EFAULT passed`
serial marker. It built `boot-uefi` with the unsupported-hosted UEFI cross target
into session scratch storage, preserving the other session's target/ESP images.
The serial log is at
`/home/jeremy/.jcode/scratch/p0-usercopy-guest/serial.log`. No AWS instance was
launched, so no `.metal` acceptance is claimed.

Kani changes `MAX_MEMORY_REGIONS` from 128 to 4 and recycled-frame capacity from
4096 to 16. These are materially smaller configurations. Bounded successes need
an explicit generalization argument or production-parameter proofs.

Kernel harnesses do not close P0 by composition. Quota checked-add, clock
saturating-subtract and same-tenant SMT comparison are local expressions, not
proofs of resource creation, freeze/thaw or actual scheduling. VFS containment
uses six abstract tokens rather than the resolver, and its `has_dotdot` flag is
never set true. Syscall denial checks the production classifier but not dispatcher
coverage. ELF interpreter parsing receives only zero-filled slices shorter than
64 bytes, not arbitrary malformed contents. Checksum determinism calls the
production function but does not establish protocol correctness. Fork RNG calls
production methods with hosted entropy and checks an epoch plus one output pair,
not lifecycle coverage or cryptographic security.

## Ordered missing obligations

The order below gives a dependency order for implementation proofs, not a
promise that one subsystem can be accepted while its prerequisites remain open.
Every proof must name the production function or refinement relation it covers.

### P0.1: Establish ownership and a sound safe HAL boundary

**Status: missing implementation proof.** Begin here because higher safe Rust
relies on these contracts.

1. Define disjoint physical states: unavailable/firmware/MMIO, kernel image,
   page-table, kernel heap/stack, tenant-private, read-only shared CAS/CoW and
   device-owned DMA. State who may read, write, map, free and transfer each.
2. Make safe APIs enforce their preconditions, rather than leaving them in a
   `SAFETY` comment. `PhysFrame` currently has a public address and is `Copy`.
   `zero_frame`, `write_frame`, deallocation, raw-root switching and mapping
   therefore need ownership/provenance enforcement. Alignment is not ownership.
   The kernel heap is the first enforced state (see the reservation section);
   all other states remain unenforced.
3. The former public `CpuContext` register image and safe arbitrary-stack/switch
   APIs have been removed from the public surface. Preparation and raw switching
   are private unsafe operations used only by a guarded fixed-stack selftest.
   Checked return-slot arithmetic, actual bounded preparation and concrete layout
   now have production-connected proofs. A future scheduler still needs enforced
   stack ownership, suspension lifetimes, CPU exclusivity and complete context
   restore proofs. Privatizing this selftest machinery is not that scheduler API.
4. Include initialization/reinitialization, teardown, stale handles, duplicate
   handles and error paths. A `# Safety` section on a safe function does not
   make arbitrary safe calls sound.

**Required evidence:** capability/state invariants linked to actual exported
APIs, negative safe-call regression tests, and implementation proofs that no
safe caller can cause invalid physical writes, frees or control transfers.

### P0.2: Allocator correctness, reservations and zero-before-exposure

**Status: narrow bounded allocator harnesses only.**

- Validate or normalize BootInfo regions: non-overlap, overflow-safe alignment,
  bounded counts, actual usable RAM, exclusion of live boot/kernel/firmware
  objects and stable identity/direct-map reachability.
- Prove uniqueness for arbitrary legal allocation/free histories, valid
  contiguous extents, accounting conservation and exact-once release. Cover
  full recycle storage, exhaustion, partial construction and error rollback.
  The new reclamation checks establish issued-address membership and reject an
  already-recycled duplicate, but do not establish ownership of a live allocation
  or reject a stale handle after the same address has been reallocated.
- Prove the global lock and interrupt protocol actually serialize every relevant
  access. Sequential Kani lock tests do not justify SMP or IRQ safety.
- Track an initialization state. Allocation alone does not zero frames. Every
  byte exposed to a different tenant, including ELF padding, BSS, partial final
  pages and failed/retried mappings, must be initialized before publication.
- Prove heap backing ownership, alignment/split/coalesce invariants, valid
  `GlobalAlloc` behavior and no overlap with page tables, stacks or DMA buffers.

**Required evidence:** production allocator state proofs, explicit assumptions
for valid deallocation, zeroing-to-publication proof, and reuse/OOM regression
tests. Capacity reductions need a stated generalization argument.

### P0.3: Real page-table operations and mapping lifecycle

**Status: production 4K admission/encoding and usercopy permission-decision
proofs plus selected fork tests, not an implementation isolation proof.**

- Cover `map_4k`, `unmap_4k`, `translate`, `create_user_pml4`, root switching and
  all permission changes. Prove canonical/aligned addresses, valid frame ranges,
  reserved-bit validation and effective permissions at **every** level.
- No user mapping may reach kernel frames, page tables, another tenant's private
  frames or MMIO. W^X must hold across writable aliases as well as individual
  leaves. Shared frames require explicit immutable ownership/refcounts and
  private-copy-before-write, not two independent model arrays.
- Prove existing mapping replacement, huge-page encounters, ancestor permission
  promotion, OOM rollback and destruction preserve tree and ownership invariants.
  Current generic mapping takes raw frame/root values and can overwrite leaves.
- Prove TLB ordering before reuse, including remote shootdown, PCID tagging and
  global entries. Local `invlpg` and CR3 writes alone are not an SMP lifetime
  proof. KPTI and PCID detection are not proof of enabled, correct isolation.
- For the serialized fork tree, connect production `ForkMemory` traversal tests
  to the unsafe `Hardware` implementation. Establish its assumed acyclic,
  non-aliased private 4 KiB RAM tree and rejection of unsupported huge/global
  leaves. Show every partial allocation is reclaimed exactly once.
- Prove parent lifetime/quiescence, owner-CPU checks, child activation, exec root
  transitions and restoration-before-destruction. Include callback re-entry,
  failure cleanup and all alternate APIs. A non-Send scoped handle does not by
  itself prove the global callback protocol or prevent interrupt interleaving.

**Required evidence:** production walker/clone/destroy proofs with an explicit
memory model, fault-injection tests at each allocation, and QEMU mapping and
serialized fork tests. Existing hosted mock-memory tests cover selected actual
fork algorithms, not hardware page-table semantics or arbitrary inputs.

### P0.4: Usercopy, recoverable faults and concurrent address-space mutation

**Status: production range/permission decisions and immutable fault-classification
policy have implementation-connected proofs. Actual #PF recovery has QEMU evidence.
Complete copy/fault correctness and concurrent mapping safety remain open.**

The guest copy paths now validate the entire span and effective P/U permissions
at every walked level, plus W for writes. They copy through two assembly `rep movsb`
sites instead of Rust `copy_nonoverlapping`. The page-fault handler recognizes
only these exact instruction addresses and redirects ordinary supervisor-mode
user-address data faults to a fixed `-EFAULT` return stub, before invoking the
process callback. Immutable linker-derived metadata avoids a shared mutable fixup
slot across CPUs or nested calls. This does not pin mappings or prove frame ownership.

The common classification function is Kani-checked. Actual instruction encoding,
linker metadata, trap-frame layout, register/stack restoration and `iretq` remain
trusted implementation obligations, not machine-code proofs. QEMU fault injection
covers protected writes, absent reads/writes and partial copies across a page edge;
it does not establish raced-unmap or arbitrary-interleaving correctness.

Required implementation obligations:

1. Validate the complete span, effective USER bits, writable destinations and
   readable source policy. Cover page edges, empty slices, overflow, huge pages,
   guard pages and noncanonical pointers. State null/zero-length ABI semantics.
2. Prove source/destination lifetime and aliasing discipline, including aliases
   through physical/direct mappings and concurrent Rust references. Assembly
   copying removes the `copy_nonoverlapping` intrinsic but does not make mapping
   arbitrary Rust objects into userspace sound.
3. Pin mappings or synchronize against unmap/protect/CoW/teardown on every CPU
   from validation through copy. Also prevent migration or root switching from
   changing the address space being checked.
4. Provide a proved recovery path for faults inside the copy only, preserving
   kernel stacks/registers and returning Linux `EFAULT`. Specify allowed partial
   copies. Distinguish a tenant fault from an internal kernel fault.
5. Connect syscall buffer validation, strings, iovecs and structure fields to
   these APIs. A wrapper proof is insufficient if an alternate path bypasses it.

**Concurrent-mutation status (2026-12-03).** The walk and copy run inside
`tlb::pinned_usercopy` (interrupts off), so a completed shootdown is a grace
period: no frame or table is freed while a CPU is still copying through it
(`tlb` Kani: `prove_shootdown_ack_implies_no_stale_translation`,
`prove_pinned_waiter_never_acks`). `prove_usercopy_race_accesses_only_user_leaves`
models unmap, write-protect, remap to another frame and U-bit clearing between
validation and copy. It proves that, under the paging invariant "every present
leaf in `[USER_MIN, USER_MAX)` carries FLAG_USER", every transferred byte went
through a present U=1 (and W=1 for writes) leaf and every other access is a
recovered `-EFAULT` with an exact prefix. Its `kani::cover!` shows the invariant
is load-bearing: at CPL0 without SMAP a supervisor-only leaf does not fault, so a
U-bit downgrade would be a silent copy. All production mapping paths (mmap,
mprotect, brk, ELF, vDSO, demand/CoW faults) use `PageFlags::USER_*`, and since
adf9ab8 `checked_leaf_4k` rejects any non-USER leaf below the canonical hole
(Kani `prove_leaf_admission_exact_contract`; QEMU selftest asserts the mapper
refuses KERNEL_RW there). Since 207131e/91e539e the kernel sets CR4.SMEP/SMAP
when CPUID reports them, wraps only the two copy calls in STAC/CLAC, and CLACs on
every interrupt/exception entry (interrupt gates keep the interrupted AC). The
QEMU selftest probes a supervisor load from a present USER page outside the
window and requires a recovered fault (`smap=on, stray user read faulted` on the
cloud KVM host, Xeon 6975P-C). Without SMAP the probe is reported `unsupported`
and the paging invariant remains the only defence.

CoW: there is no lazy CoW today (fork copies private pages eagerly; writing a
shared CAS page breaks it at mprotect/fault-in time), so a present RO leaf in a
writable VMA does not arise. `syscall_accept` checks read() into an mprotect'd
private file page and a fork-inherited buffer. If lazy CoW lands,
`fault_in_range` must handle write faults on present RO leaves.

PROT_NONE (1e8563e): the VMA has no present bit, faults and usercopy are denied,
and snapshot restore never maps it RX. mprotect(PROT_NONE) over pages that are
already present (574a619) rewrites them as non-present `USER_NONE` leaves
(software bit 10, NX) that keep their frame: user access SIGSEGVs, usercopy
returns EFAULT, fork copies the data, and mprotect back restores it
(syscall_accept, cloud acceptance PASS). Snapshot capture reads these leaves
through `paging::read_prot_none_page`, and restore reinstalls `USER_NONE`.
Kani `prove_leaf_admission_exact_contract` covers the encoding. Images carry
`PROT_NONE = 3` (7a01c61). A freeze/export/import/thaw case (b3877ad) checks
that in the imported clone the page still SIGSEGVs and EFAULTs and that its
contents survive mprotect back. Pipe read() is Linux-exact (b3877ad): bytes that
fail to reach user memory stay in the pipe, and a partial copy returns the
count copied (syscall_accept, cloud acceptance PASS). 834e858 extends this to
readv (iovec array imported first, so a bad array is EFAULT with nothing
consumed) and AF_UNIX SOCK_STREAM read/recv. SOCK_SEQPACKET drops a record
whose copy faults, as Linux `unix_dgram_recvmsg` does. splice is not
implemented (ENOSYS). preadv/pwritev(2) (and the v2 forms) return the
bytes moved before a faulting segment, and AF_UNIX recvmsg leaves stream
bytes and their SCM_RIGHTS descriptors queued when the iovec faults
(d0b33f1, `msg_iov_accept` in syscall_accept: preadv/pwritev offsets and
ESPIPE, SCM_RIGHTS pipe passing, MSG_PEEK, MSG_DONTWAIT, MSG_CTRUNC,
MSG_TRUNC, MSG_CMSG_CLOEXEC; cloud acceptance PASS).

Raced unmap (f9e4927): `syscall_accept` runs pwrite/pread on a 2-page region
while a sibling thread munmaps, remaps and write-protects it 3000 times under
`-smp 2`. It requires only a count or EFAULT and no foreign bytes, and it passes.
It is weak evidence. Without a periodic `sched_yield` in the copying thread, the
mutator never finished 3000 iterations in 2M copy iterations, so sibling
threads did not overlap on the two CPUs. With the yield, all 3000 mutations ran
within 64 copy iterations (0 EFAULTs). The run therefore exercises interleaving
at syscall granularity, not mid-copy unmap. Open: true concurrent overlap (needs
sibling threads running on different CPUs) and the scheduler starvation
finding.

**Required evidence:** implementation-connected usercopy/fixup proofs plus QEMU
fault injection for absent, protected, supervisor-only, cross-page and raced
mappings. Hosted code deliberately rejects nonempty copies and cannot test this.

### P0.5: Syscall, trap, context and CPU-local state

**Status: production private-context layout/preparation proofs, production
STAR/GDT privilege-level and user-return admission proofs (see "Privilege-transition
admission"; `prove_star_gdt_privilege_levels` covers both the Intel RPL-forcing and
the AMD verbatim-SS `sysretq` selector models via `sysret_selectors_amd`, the
c8a.metal #GP(0x18) regression), selected encoding models and integration tests. Entry/exit assembly is translation-validated (scripts/verify-entry-asm.py), context-switch assembly,
interrupt state and scheduler lifetimes remain unproved.**

- Prove actual entry/exit assembly matches Rust struct layouts and ABIs, preserves
  required GPRs and flags, uses valid bounded aligned stacks, and handles nested
  entry, IRQ/NMI/exception frames and stack exhaustion without memory corruption.
- Validate all user-controlled RIP/RSP/RFLAGS and TLS bases before privileged
  instructions. Noncanonical SYSRET targets or invalid MSR values must not crash
  the kernel or permit privilege escalation. Include signal/thread restore paths.
- Prove register scrubbing/isolation across tenants, including FS/GS, kernel GS
  transitions where used, debug registers and floating-point/vector state.
  `FxState` explicitly covers legacy x87/SSE, **not complete XSAVE/AVX state**.
  A baseline codegen assumption is not proof that tenant extended state is isolated.
  Extended-state scrub: Kani `prove_initial_fx_image_scrubbed` shows the image
  every fresh Ring 3 entry XRSTORs has zero x87/XMM/AVX payload, reset FCW and
  MXCSR, and XSTATE_BV within XCR0 with AVX clear. The boot selftest
  `xstate_scrub_selftest` (XRSTOR/XSAVE only, so the soft-float check still
  passes) loads a dirty XMM0/YMM0-high/MXCSR image, then the initial image, and
  checks they were reset: ok=true on the XSAVE path (`run-qemu-xstate-scrub.sh`,
  -cpu max) and the FXSAVE path (default run-qemu.sh), cloud runner rc=0. A
  negative control (same check with the scrub load skipped) reports the leak:
  `control_detects_leak=true` on both paths. Inherited-state paths (fork,
  SwitchThread) restore same-tenant images by design.
  Debug registers: `hal::debugreg::init_cpu` resets DR0-3/DR6/DR7 to
  architectural reset values on the BSP and every AP before user code (no
  breakpoint API exists, so they stay disarmed). Kani `prove_dr7_reset_disarmed`,
  host test, and `scripts/run-qemu-debugreg.sh` (cloud runner, rc=0,
  `DR7=0x400 disarmed=true`).
- Current syscall stacks/return pointers/saved registers and trap GDT/TSS/IDT
  include global mutable storage. Prove a serialized BSP-only entry contract
  enforced at every entry point, or supply real per-CPU state and a migration,
  preemption and interrupt protocol. An atomic nesting counter is not CPU-local
  ownership or mutual exclusion for the surrounding mutable state.
  BSP-only entry contract (enforced, not yet per-CPU): APs never run Ring 3
  (they park in `sti; hlt` for shootdown IPIs). Each AP clears EFER.SCE and
  LSTAR at bring-up, so `syscall` on an AP is #UD rather than an entry onto
  the BSP's global syscall stack, and `enter_user_mode` returns -EPERM unless
  IA32_APIC_BASE.BSP is set. `scripts/run-qemu-smp4-entry.sh` (-smp 4, cloud
  runner): 4/4 online, 3 APs SYSCALL off, 0 refused entries, shootdowns acked
  by 3 APs, full suite rc=0. Real per-CPU syscall stacks/state remain open
  until the scheduler runs tasks on APs.
  `hal::percpu` (interface agreed with the scheduler): CPU identity via
  IA32_TSC_AUX/RDTSCP (APIC-id fallback), per-CPU need_resched, current_tenant,
  resched IPI on vector 0xF4, AP idle hook, and an `allow_ap_entry` gate that
  currently refuses. -smp 4 cloud run: ids consistent on all CPUs, resched IPI
  acked by 3/3 APs, gate closed; -smp 1/2 rc=0.
  swapgs entry: the syscall kernel RSP, user RSP, return RSP and exit code
  now live in a per-CPU `EntryCpu` slot (one per `MAX_CPUS`, layout pinned
  by const asserts). `syscall_entry` does `swapgs` first and before
  `sysretq` (the iret resume path swaps too), reaching the slot as `gs:[n]`;
  Ring 3 runs with GS.base=0 and the slot in KERNEL_GS_BASE, so a user
  `mov gs` cannot redirect kernel accesses. Rust code finds the slot by
  `percpu::cpu_id()`, the trampoline/exit asm take it as an argument, and
  `enter_user_mode` saves/restores the GS MSR pair so nested entry stays
  balanced. Host asm-audit tests check the swapgs pair; run-qemu.sh,
  smp4-entry and xstate-scrub pass on the cloud runner.
  Per-CPU syscall stacks: each AP gets its own `MAX_ENTRY_DEPTH` x 100 KiB
  slice set from `mm::alloc_contiguous` at bring-up (~600 KiB per AP), with
  every slice's lowest page registered as a guard that `paging::init`
  unmaps. The AP binds it to its `EntryCpu.stack_base`, and
  `enter_user_mode` returns -ENOMEM on a CPU without one. Evidence: smp4
  logs `3 distinct per-AP guarded stacks`, and run-qemu-stackguard.sh
  reports 16 unmapped guard pages (6 of them on the AP syscall stack) and both
  overflow variants hit #DF (cloud runner rc=0). Saved user regs/RIP,
  SWITCH_FX, the handler and entry depth are now per-CPU too (`CpuUser`
  slots and a per-CPU depth counter indexed by `percpu::cpu_id`, ~2 KiB
  BSS per slot); run-qemu.sh, smp4-entry, xstate-scrub and stackguard pass
  (cloud runner rc=0). Per-CPU TSS/IST: each AP loads its own GDT + TSS
  (`ap_install_tss`) whose #DF (IST1), NMI (IST2, new) and RSP0 stacks are
  freshly allocated with unmapped guard pages; the BSP TSS gained the NMI
  IST and IDT vector 2 now routes to a counting `isr_nmi`. smp4 logs `3 APs
  with private TSS/IST (#DF, NMI, RSP0), NMI gate ok=true` (`int 2` through
  the IST2 gate) and 40 guard pages (10 BSP + 3 x 10 AP); stackguard passes.
  Real NMI IPIs (ICR delivery mode NMI): smp4 sends one to each AP and logs
  `taken on own IST2 by 3/3 APs`; `scripts/run-qemu-nmi.sh` (-smp 2,
  feature `nmi-user-test`) has AP 1 send the BSP an NMI every ~200 us for
  the whole suite and requires >100 NMIs with some interrupting Ring 3
  (observed 4399 NMIs, 204 in Ring 3, suite rc=0). The NMI and #DF
  handlers are paranoid: they read IA32_GS_BASE and swapgs only when it is
  outside the per-CPU `EntryCpu` slots (`paranoid_needs_swapgs`, Kani
  `prove_paranoid_swapgs_decision`), restoring before iretq; the kernel
  keeps GS.base = slot, KERNEL_GS_BASE = 0 while in Ring 0. Under the
  storm a 200k-getpid hammer (`usertest-syscall-hammer`) drives NMIs into
  the swapgs window: observed 25654 NMIs, 46 with saved RIP ==
  `syscall_entry` (before swapgs), 183 window hits total, 0 GS-slot
  mismatches, 0 unresolved, hammer status=0; the script requires
  `at_syscall_entry>0 bad=0 none=0`. #DB on entry: closed for the CPU paths, see "#DB on IST1 and cross-CPU destroy refusal" below. No #MC-on-entry handling or test exists (vector 18 has no IST).
  `hal::syscall::resume_user(regs, pml4, handler)` (SMP3 scheduler entry)
  enters Ring 3 at a full `UserRegs` image via iretq after CR3/FS/XSAVE
  load; Kani `prove_resume_plan_matches_sysret_validation` shows it admits
  exactly what `plan_sysret` admits, and the boot suite runs the musl
  usertest through it in a fresh user root (status=0, bad RIP -> -EINVAL).
  AP entry gate open (1ff4af0): APs boot with SYSCALL off (0 refused);
  `allow_ap_entry` then lets each AP arm STAR/LSTAR/FMASK/EFER.SCE on its
  own per-CPU slot and stack (`ap_enable_syscall`; `run_user` admits an AP
  only if the gate is open and that AP is armed). Bring-up now sets
  EFER.NXE on APs (INIT resets it; NX leaves were reserved-bit #PFs).
  `run-qemu-smp4-entry.sh` requires `P0.5 AP Ring 3: gate open, 3/3 APs
  armed, user ELF exited 42 on 3/3 APs (9 syscalls, 0 on wrong CPU)` with
  the full suite rc=0. Scheduler dispatch of real tasks onto APs (SMP3,
  guppy) and the global `linux_abi` process state are still pending, so
  no tenant workload runs on APs yet. User GS.base: `arch_prctl(ARCH_SET_GS/ARCH_GET_GS/
  ARCH_GET_FS)` (EPERM for kernel/noncanonical bases via
  `is_user_gs_base`); `UserRegs.gs_base` is saved on syscall entry/preempt
  and restored on SwitchThread/SwitchTask/preempt/`resume_user` (non-user
  values load as 0). `usertest-gs-base` reads through `gs:` across 1000
  syscalls and runs twice to show a fresh task starts with GS=0 (boot log
  `P0.5 user GS ok`). Snapshot images (format v3, `RKSNAP\0\x03`) carry
  GS.base per thread, decoded only if a canonical user address; v2 images
  still import with GS.base 0 (host tests in `image_io`/`snapshot_image`).
  `snapshot_image_accept` sets GS before freeze and checks `gs:` and
  `ARCH_GET_GS` in the imported, thawed clone.
- Prove per-CPU MSR/descriptor installation and AP bring-up, including correct
  TSS/IST ownership. Connect tenant selection, core-scheduling topology and
  supported IBPB/VERW barriers to every actual cross-tenant return path.

**Required evidence:** assembly contracts or verified refinement, layout checks,
invalid-return/fault tests, nested exec tests and multi-CPU adversarial tests.
Successful serialized vfork is not general scheduler/concurrency acceptance.

### P0.6: DMA/IOMMU and device lifetime isolation

**Status: VT-d/AMD-Vi remapping with per-device domains (see "Intel VT-d DMA
remapping" below), bounded VT-d domain/ledger proofs and a proved, QEMU-tested
fail-closed admission policy, AMD-Vi DTE/IVRS parity proofs, deny-by-default VT-d and AMD-Vi interrupt
remapping (QEMU-tested). No
data-path descriptor capabilities or `.metal` acceptance.**
ENA control-plane DMA targets and MMIO bases are now HAL-owned capabilities
(see the ENA section above). NVMe data-path descriptors are now gated: every
PRP1/PRP2/PRP-list target must pass `iommu::granted(dev, frame)` (DMA-pinned
by `map_dma` and translated in the device's domain) before the doorbell, and
`unmap_dma` revokes it (pure gate `nvme_prps_granted`, Kani
`prove_nvme_gate_grant_revoke` SUCCESSFUL 7.3 s, host test `prp_gate`).
`NvmeController::stale_dma_probe` grants a frame, DMAs into it, revokes it,
then checks the gate refuses it and a forced descriptor is blocked by the IOMMU
with memory untouched ("P0.6 stale DMA ok" in `run-qemu-iommu.sh`,
`run-qemu-iommu-ir.sh`: 1 fault; `run-qemu-amd-iommu.sh`: 255 faults). On
`.metal` at rev cef42df (default fail-closed build, disposable instances
terminated and reaped): c7i.metal-24xl (i-0b5e2b12a7c527d56, VT-d, 8 units
with interrupt remapping on) and c8a.metal-24xl (i-02960c7381655099f, AMD-Vi,
4 units with IR on) both logged "P0.6 stale DMA ok" (1 fault each), the
unmapped-frame NVMe probe blocked, `nvme_ok=1 ena=ok` and self-tests passed. e1000
and ENA data-path descriptors are not yet gated.

- Discover **and enable** Intel VT-d/AMD-Vi with validated remapping tables,
  deny-by-default domains, correct requester-ID/alias scope and interrupt
  remapping as required by the hardware/security model.
- Prove device access is limited to explicit owned DMA buffers. Queue addresses,
  lengths and MMIO BARs must be validated capabilities, not untrusted integers.
  The inspected ENA APIs accept raw physical queue addresses, and NVMe submits
  physical PRP buffers. Descriptor arithmetic does not enforce ownership.
- Prove publication/completion ordering, CPU/device alias rules, buffer lifetime,
  queue bounds, reset/timeout/error cleanup, invalidation completion and no free
  or cross-tenant reuse while DMA is possible. Include freeze/thaw quiescence.
- Fail closed if remapping or required isolation features cannot be established.
  ACPI table identification and a DMA roundtrip are not an isolation test.

**Required evidence:** implementation-connected domain/buffer state proofs,
malicious descriptor/completion tests, and disposable AWS `.metal` DMA and
interrupt-isolation acceptance with bounded-TTL cleanup. Virtualized Nitro and
QEMU results do not satisfy the bare-metal gate.

## Explicit trust assumptions and remaining external validation

1. Rust compiler, assembler/linker, Kani/CBMC and any future proof engine behave
   according to their documented semantics. Pin versions and inspect unsupported
   features, unwind limits, stubs and cfg substitutions. A sequential proof
   cannot silently stand in for a concurrent memory model.
2. Firmware/UEFI handoff, ACPI/PCI discovery and boot image authenticity need a
   stated trust boundary. If initially trusted, enumerate the necessary facts
   about region validity, reserved memory, MMIO layout and initial mappings.
   Otherwise validate them before unsafe access. Identity-mapped physical RAM is
   a current implementation assumption, not the target HHDM design itself.
3. CPU/MMU, cache coherency, interrupt delivery, IOMMU and device behavior must
   match an explicit hardware model. State CPU feature requirements and reject
   unsupported configurations. Silicon/firmware bugs and physical attacks are
   not eliminated by source-level proofs.
4. Do not assume away tenant-triggerable races, malformed inputs, OOM or device
   errors. Single-CPU/serialized restrictions are acceptable only as enforced
   temporary scope restrictions, not claims of full multi-tenant correctness.
5. Hardware entropy and a cryptographic RNG construction require independent
   security justification. SplitMix bijectivity and xoshiro256** output divergence
   do not prove a CSPRNG, collision freedom or reseeding on every user-return path.
6. Microarchitectural noninterference is not implied by architectural mapping
   isolation. Core scheduling, barriers and KPTI need their own implementation
   and hardware assumptions. No claim of eliminating every timing channel is made.
7. AWS `.metal` tests validate hardware assumptions and integration, not universal
   correctness. Proofs do not substitute for those tests or for Linux ABI and
   end-to-end workload acceptance.
8. **Explicit gap: unmechanized responder independence.** Shootdown liveness
   for every CPU count (`prove_shootdown_live_all_cpu_counts`) takes the per-CPU
   fair-round lemma as its `relax`. That lemma is proved only in the 3-CPU TSO
   harness. Lifting it to N CPUs relies on each responder touching only its own
   TLB and its own `ACK[c]` slot, which is checked by code inspection, not by a
   proof. **Partly closed:** `prove_respond_frame_condition` (Kani, production
   `respond` + `X86Responder` over the production `REQ_GEN`/`ACK` statics, any
   CPU index up to 256) proves that a response writes exactly `ACK[c] := REQ_GEN`
   and leaves every other slot and `REQ_GEN` unchanged, so responders commute. What
   remains trusted: `flush_all` touches only the local TLB (a hardware fact), and the
   commutation argument itself, which is still on paper.

## Closure checklist

- [ ] Each safe HAL primitive has an enforceable ownership contract and proof.
- [ ] Allocator, zeroing, mapping/reuse and teardown compose without hidden gaps.
- [ ] Usercopy permissions, synchronization and recoverable faults are proved.
- [ ] Actual entry/return/context code and CPU-local state are covered.
- [ ] DMA domains and buffer ownership are implemented and proved.
- [ ] Proof logs identify revision, configurations, bounds and trusted assumptions.
- [ ] QEMU hostile-input/regression tests and AWS `.metal` gates pass separately.

Status of the two boxes worked on in the 2026-12-11 `codev/k-p0` pass (still
unticked, see the section at the end of this file for what is missing):
entry/return/context (#DB-on-entry closed; #MC without IST, `switch_context_raw`
selftest asm, AMD `.metal` run open) and teardown composition (cross-CPU
loaded-root refusal added; the kernel lease/idle protocol that keeps roots
unloaded, SC atomics and NMI premises remain trusted).

Until these close, report individual helper/bounded proof results by name. Do
not report P0, an entire unsafe module or multi-tenant isolation as verified.

### Intel VT-d DMA remapping (December 2, 2026)

`hal::dmar` parses the ACPI DMAR table (DRHD units, device scopes, RMRRs) with
a safe bounded parser. `hal::iommu` initializes each DRHD unit lazily on the
first driver `attach`: root table, per-bus context tables, one domain (DID) with
a private second-level page table per attached PCI function, register-based
global context/IOTLB invalidation, `TE` enable, and polled fault-recording
registers (`poll_faults`). NVMe, e1000 and ENA call `iommu::attach` before bus
mastering and `iommu::map_dma` for every queue/buffer frame (IOVA = PA).
Unattached devices have no context entry and are blocked. A `DmaLedger` gives
every frame at most one owner, and IOMMU table frames belong to reserved DID 0.

Evidence: hosted tests over a simulated table memory; Kani
`prove_device_mapping_confined_to_domain`, `prove_ledger_exclusive`,
`prove_context_entry_and_slot_encoding`, `prove_dmar_parser_panic_free_and_bounded`;
`scripts/run-qemu-iommu.sh` (QEMU `-device intel-iommu`) boots the full suite
with NVMe translated and requires a recorded remapping fault and untouched
memory for an NVMe Identify aimed at an unmapped frame; `IOMMU=1
scripts/run-qemu-net.sh` passes external e1000 HTTP through VT-d.
Fail-closed (December 3, 2026): if DMAR/IVRS is advertised but remapping init
fails, or (now by default) no DMAR/IVRS exists at all, `attach` refuses and the
driver never enables bus mastering. The only opt-out is an explicit
`RK_REQUIRE_IOMMU=0` build (`hal::iommu::require_from_env`; any other value or
unset means required), set by plain-QEMU/bench scripts and the labelled
`iommu-off` metal perf arm, and logged per device as "NOT isolated". Evidence:
Kani `prove_iommu_admission_fail_closed`, host tests `fail_closed_policy` and
`require_switch_defaults_fail_closed`, and `scripts/run-qemu-iommu-required.sh`
(plain QEMU, default build: refusal logged, no untranslated DMA, no attach;
passed on the cloud runner). AMD-Vi parity: the domain
confinement/revocation harnesses already cover both `PteFormat::Vtd` and
`PteFormat::AmdV1`; the production DTE encoding is now the pure
`amd_dte`/`amd_blocked_dte`/`amd_dte_offset` used by `amd_attach`/init, with
Kani `prove_amd_dte_encoding` (roundtrip, blocked DTE denies all DMA, disjoint
in-table entries; 0.2 s) and `prove_ivrs_parser_panic_free_and_bounded`
(80-byte arbitrary table, capacities 2 under Kani; 848 s) as counterparts of
the context-entry and DMAR parser proofs. `scripts/run-qemu-amd-iommu.sh`
passed on the cloud runner (unmapped NVMe DMA blocked, 255 faults recorded).
Not modeled: AMD command-ring/COMPLETION_WAIT invalidation ordering. First `.metal` AMD-Vi
evidence (c8a.metal, rev 545b26d, default fail-closed build, disposable
instance terminated): 4 AMD-Vi units translating, NVMe 05:00.0 in domain 1 with
its stray Identify to an unmapped frame blocked (1 IOMMU fault) and `nvme_ok=1`,
ENA 46:00.0 attached to domain 2. The run failed overall because ENA CREATE_SQ
returned status 6 with no IOMMU fault (a separate open ENA issue), so this is
partial hardware evidence, not P0.6 acceptance.
VT-d interrupt remapping: when a unit advertises ECAP.IR and QI, init enables
queued invalidation (all later context/IOTLB flushes go through QI with a wait
descriptor), installs a 256-entry all-zero (not-present) IRTE table, keeps
compatibility-format interrupts blocked (CFIS verified clear) and sets IRE. Every
device MSI or DMA write to 0xFEEx_xxxx is thus blocked until a source-validated
IRTE is installed (drivers currently poll, so none are). Kani
`prove_vtd_interrupt_remapping_encoding` (IRTE encode/decode with full SID
validation, zero entry produces no interrupt, remappable MSI handle roundtrip,
compat format never treated as remappable, QI tail and wait encoding) passed in
0.23 s; host test `vtd_ir_encoding`; `scripts/run-qemu-iommu-ir.sh`
(intel-iommu,intremap=on) and `IOMMU=1 run-qemu.sh` both passed on the cloud
runner with "interrupt remapping on". Not modeled: QI hardware ordering.
AMD-Vi interrupt remapping: every DTE quadword 2 carries IV=1, IntCtl=00
(target abort), no INIT/ExtInt/NMI/LINT pass-through and a shared all-zero
256-entry IRT (RemapEn=0), followed by INVALIDATE_INTERRUPT_TABLE (or
INVALIDATE_IOMMU_ALL). Kani `prove_amd_interrupt_remapping_encoding` passed in
0.06 s; host test `amd_ir_encoding`; `scripts/run-qemu-amd-iommu-ir.sh`
(amd-iommu,intremap=on) and `run-qemu-amd-iommu.sh` both passed on the cloud
runner with DMA confinement intact.
Gaps: interrupt remapping not yet verified on `.metal`. P0.6 remains open until hardware acceptance.

### Shared page-table walker and IOMMU revocation (December 2, 2026)

**Refactor.** `paging::walk` is a safe, generic 4-level walker over a
`TableMemory` trait (`read`/`write`/`alloc_table`). Production `paging::map_4k`,
`unmap_4k` and `translate` on x86_64 are now thin wrappers that run exactly
`walk::map_4k_in` / `unmap_4k_in` / `translate_in` over `ActiveTables`
(identity-mapped volatile access, the only remaining `unsafe` in that path),
plus admission (`is_kernel_reserved_frame`, serialized-fork lock) and `invlpg`.
Kani harnesses instantiate the same generic code with a bounded sparse model
memory whose `read`/`write` assert they only touch allocated table frames.

**New Kani harnesses (all SUCCESSFUL):**

| Harness | Property (production code under test) | Time |
|---|---|---|
| `paging::mapping_proofs::prove_map_4k_exact_effect_and_wx` | For any VA, frame, flag bits and nondeterministic OOM at every table allocation: on success `va|off` translates to exactly `frame|off`, effective permissions (ANDed U/W, ORed NX over all 4 levels) satisfy W^X, U iff requested, user leaves only in the user range; no other page becomes mapped; on failure the page is unmapped; the walker never reads/writes a non-table frame. | 3.7 s |
| `paging::mapping_proofs::prove_map_4k_preserves_other_mappings` | Installing a second mapping (shared ancestors, USER promotion, OOM) never changes an existing mapping's frame, W, NX or U. A supervisor leaf never becomes user-accessible. | 8.3 s |
| `paging::mapping_proofs::prove_unmap_4k_exact_effect` | `unmap_4k_in` returns exactly the mapped frame for the target, `None` for any other address, and leaves other mappings intact. | 12.6 s |
| `iommu::proofs::prove_unmap_revokes_device_access` | Production `IommuSpace`: a foreign domain can neither unmap nor map another domain's frame; after the owner unmaps, the device translation is gone and the ledger frees the frame. Read-only maps stay read-only. | 45 s |

Non-vacuity check: replacing the admitted leaf in `walk::map_4k_soft_in` with
raw `frame|flags|P` makes `prove_map_4k_exact_effect_and_wx` FAIL on six
assertions (W^X, phys, user range, stray mapping), then restored.

Configuration: Kani 0.68.0, CBMC 6.11.0, `cargo kani -p hal --lib`, base
revision noted in the commit introducing this section; model bounds: 7 table
frames, 8 written entries (two mappings), unwind 10. Regression:
`./scripts/run-qemu.sh` and `./scripts/run-qemu-iommu.sh` pass with the refactor.
`lapic` was added to `scripts/unsafe-proof-ledger.txt` (it had unsafe code and
neither harness nor ledger entry, so `verify-unsafe.sh` failed at step 2).

**Still unproved (honest scope):**
- Proofs are bounded (two mappings, fresh root). Arbitrary pre-existing trees,
  firmware huge-page trees, and `create_user_pml4`/`clone`/`destroy` are not
  covered by these harnesses. `ActiveTables` correctness (identity map, the
  tree being acyclic and exclusively owned) is a trusted assumption.
- `map_4k` still replaces an existing leaf silently (the old frame leaks/aliases
  unless the caller unmaps first). Proved: replacement affects only that VA.
- Cross-address-space aliasing: the walker does not know frame ownership, so
  two tenants mapping the same `PhysFrame` is prevented only by allocator
  discipline. `PhysFrame` is still `Copy`; stale handles to a reallocated
  frame remain undetectable (P0.1 linear ownership remains open).
- TLB: only local `invlpg`; no remote shootdown/PCID proof.
- IOMMU: still fail-open if VT-d init fails, no AMD-Vi, no interrupt remapping,
  and nothing stops `mm::dealloc_frame` of a frame still DMA-mapped.
- Privilege transitions: admission/sanitization logic is proved (see above);
  entry/exit assembly, `sysretq`/`iretq` and per-CPU state remain unproved.

### Linear frames, usercopy composition and sysret planning (December 3, 2026)

**P0.1 linear ownership (partial).** `PhysFrame` is no longer `Copy`/`Clone`
(compile_fail doctests), so code outside `hal` cannot duplicate an owner token.
`paging::map_4k` consumes the frame: the page table owns it, it is freed on
error, and a replaced private leaf is released after the flush (this supersedes
the "replaces silently / still `Copy`" gaps listed in the previous section).
Cache-shared frames are a separate `Copy` `SharedFrame` capability.
`map_4k_shared` rejects writable flags, and `unmap_4k_entry` returns
`Unmapped::{Owned, Shared}`, so a shared CAS frame can never be freed through an
unmap. `hal`-internal `alias()` remains for driver DMA bookkeeping and selftests.

| Harness | Property (production code) | Time |
|---|---|---|
| `mm::proofs::bitmap_recycler_never_double_allocates` | Production bitmap recycler (the mode used after boot): a symbolic pre-bitmap stack history migrated by `enable_bitmap`, then 6 arbitrary alloc/return steps over 3 frames including stale, duplicate, foreign and misaligned returns. A frame is never issued while live, returns succeed iff the frame is live, no OOM while a frame is free, and accounting is conserved. Removing the duplicate-bit check makes it FAIL. | 35 s |
| `uaccess::proofs::prove_usercopy_composition_and_fault_recovery` | `copy_from_user`/`copy_to_user` now share `copy_checked`. Harness runs it with production `fault::recovery_target` and a byte-level `rep movsb` model (CPL0, CR0.WP=1). Each page may be concurrently unmapped or write-protected between validation and copy. The copy runs iff every page validated. Every racing fault is recoverable, Ok means an exact full copy, and EFAULT means only an exact prefix was transferred. Making the classifier reject protection faults makes it FAIL. | 1.8 s |
| `syscall::proofs::prove_sysret_plan_admits_only_safe_ring3_state` | `dispatch_syscall`'s register logic is now the pure `plan_sysret`. For any frame and handler action, every `sysretq` plan has RCX < USER_MAX, sanitized R11 (IF set, IOPL/NT/VM clear), and on a thread switch RSP <= USER_MAX, a canonical FS.base and an exact GPR/FX restore. Rejections exit 139 with the frame untouched. The Return path now also checks RCX. Dropping that check makes it FAIL. | 2.3 s |

**Full run.** `scripts/verify-unsafe.sh` at 251a42e (Kani 0.68.0, CBMC 6.11.0,
now `--jobs ${KANI_JOBS:-16}`): hal 52/52 and kernel 2/2 harnesses SUCCESSFUL,
10/19 unsafe modules have harnesses and 9 are explicitly ledgered, exit 0, 720 s wall time.
The long pole is `dmar::proofs::prove_dmar_parser_panic_free_and_bounded` at
715 s. The IOMMU harnesses take 81 to 118 s. `run-qemu.sh` and `run-qemu-iommu.sh` pass.

**Still unproved:** `rep movsb`, the fixup stub, `syscall_entry` push/pop
order, `sysretq`/`iretq` and trap frames are modelled or trusted, not
machine-code proofs. Usercopy does not pin mappings (a raced page remapped to a
*different* user frame is copied without fault), and supervisor remaps in the
user range are excluded by the model (no SMAP). There is no remote TLB shootdown.
`dealloc_frame` of a still-DMA-mapped frame is not prevented. `hal` itself can
still forge frames (`from_raw`). The IOMMU is still fail-open with no AMD-Vi.
Nothing has been verified on `.metal`. The P0 box stays unchecked.

### DMA pins, IOMMU fail-closed, AMD-Vi and TLB shootdown (December 3, 2026)

These supersede the "dealloc of a DMA-mapped frame", "fail-open", "no AMD-Vi",
"usercopy does not pin" and "no remote TLB shootdown" gaps listed above.

| Harness | Property (production code) | Time |
|---|---|---|
| `mm::proofs::dma_pinned_frames_never_reissued` | `iommu::map_dma` pins a frame in the production `DmaPin` table; `dealloc_frame` of a pinned frame is deferred, and `unmap_dma` unpins only after the PTE is removed and the IOTLB flush succeeded. Over arbitrary map/unmap/free/alloc sequences, a pinned frame is never reissued. Disabling the deferred-free check makes it FAIL. | 274 s |
| `iommu` domain harnesses (`prove_device_mapping_confined_to_domain`, `prove_unmap_revokes_device_access`) | Now take a symbolic `PteFormat {Vtd, AmdV1}`, so both the VT-d and AMD-Vi v1 table builders/walkers are covered. | 23 s (both) |
| `tlb::proofs::prove_shootdown_ack_implies_no_stale_translation` | Production `tlb::shootdown` and `tlb::respond` (generic over the platform hooks) against a 3-CPU model with nondeterministic TLB fills, pinned usercopies (interrupts off, so no IPI delivery) and IPI delivery. If `shootdown` returns `true`, no target CPU caches the unmapped translation or is copying through it; every acknowledgement satisfies the same invariant. Mutations: ack before flush FAILS; returning before all acks FAILS. | 0.6 s |
| `tlb::proofs::prove_two_initiators_never_deadlock` | Production `shootdown` + `acquire_step`: CPU 0 holds the lock, CPUs 1 and 2 are each symbolically a second initiator spinning with interrupts off (or idle, or inside a pinned copy). Under fair scheduling the shootdown is acknowledged within 2 waits. Mutation: removing the answer-while-waiting in `acquire_step` FAILS. | 0.4 s |
| `tlb::proofs::prove_pinned_waiter_never_acks` | A waiter that is inside a pinned copy gives up instead of acking, so its copy is never left racing a freed frame. Mutation: dropping the pinned check FAILS this and the safety harness. | <0.1 s |

**Implementation.**
- *IOMMU fail-closed:* `Phase::Failed` (malformed DMAR/IVRS or no unit initialized)
  makes attach/map return Err, so drivers never enable bus mastering. Hosts with
  no DMAR/IVRS log `DMA untranslated (dev mode)`. `RK_REQUIRE_IOMMU=1` refuses
  them too. Pure policy `iommu::admit` has a host test.
- *AMD-Vi:* panic-free IVRS parser (host tests + fuzz), device table blocked by
  default, command ring (INVALIDATE_DEVTAB_ENTRY, INVALIDATE_IOMMU_PAGES,
  COMPLETION_WAIT), event-log faults, IVMD unity maps. `scripts/run-qemu-amd-iommu.sh`
  passes, with blocked DMA faulting as intended.
- *TLB shootdown:* `paging::flush_tlb` = local `invlpg` + an acknowledged IPI
  (vector 0xF2) to every registered CPU. Responders flush the whole TLB
  (CR4.PGE toggle, all PCIDs) before acking. Each unmap/replace path frees the old
  frame only if the shootdown was acknowledged; on timeout the frame is leaked,
  never reused. APs now load the shared GDT/IDT, get a private stack, and register
  (set online, then flush) before enabling interrupts.
- *Usercopy pin:* `copy_from_user`/`copy_to_user` run the walk and copy inside
  `tlb::pinned_usercopy` (interrupts off), so a shootdown, and with it any frame
  release, cannot complete mid-copy. This closes the "raced remap to a different
  frame copied without fault" gap.
- QEMU (`-smp 2`): `P0 TLB shootdown ok: acked by 1 APs` in `run-qemu.sh`,
  `run-qemu-iommu.sh` and `run-qemu-amd-iommu.sh`. 137 host tests pass.

**Still unproved / gaps.**
- The Kani model of the shootdown is sequentially consistent. x86-TSO plus the
  SeqCst/Acquire/Release atomics used is argued, not proved. The IPI, `invlpg`,
  the CR4.PGE flush and the `cli` pin are trusted hardware semantics.
- *Initiator liveness (fixed in a later commit):* a would-be initiator now waits
  with `try_lock` and answers any request addressed to itself while it waits, so
  two initiators with interrupts off cannot wait on each other. Bounded
  liveness for two concurrent initiators is now Kani-proved (above), under a
  fairness assumption and 3 CPUs; unbounded/N-CPU liveness is argued. Responders flush everything instead of the targeted PCID/VA. A CPU
  that faults inside a pinned copy and then initiates a shootdown can ack while
  its copy is in flight. Safety then rests on the proved usercopy fault recovery
  (a removed page faults to EFAULT), not on the pin.
- *Teardown (fixed):* `destroy_user_pml4` and serialized-fork `end` now free
  tables only after `tlb::flush_all_cpus` is acknowledged; otherwise the tree is
  leaked. The QEMU arena teardown still reclaims with 0 leaks.
- *Metal (dove run 9, 85f99d6, c7i.metal-24xl, legacy BIOS):* `P0 TLB shootdown
  ok: acked by 95 APs`, no IOMMU faults, all 4 scripted workloads pass. NVMe/ENA
  ran `DMA untranslated (dev mode)` because boot-bios never passed the RSDP to
  the kernel, so the DMAR was not found. **Correction (dove run 11):** the DMAR
  exists on BIOS metal: 8 VT-d units (0x9e7fc000 .. 0xfaffc000), none
  INCLUDE_PCI_ALL. HEAD then panicked `device not covered by any remapping
  unit`: NVMe 0c:00.0 sits behind 06:01.0 -> 07:00.0 -> 08:00.3 and ENA 32:00.0
  behind 08:05.1, but the matcher only compared the scope's first hop.
  *Fix:* `dmar::DeviceScope` keeps the whole path; `resolve` walks hops through
  bridge secondary buses (`BridgeLookup`, read from PCI config 0x0C/0x18 on hw);
  sub-hierarchy scopes cover the bridge and every bus in
  secondary..subordinate, endpoint scopes match exactly. Host tests use a
  synthetic 8-unit c7i DMAR with these bridge paths
  (`c7i_metal_devices_behind_pcie_switches_are_covered`,
  `multi_hop_endpoint_scope_resolves_through_bridges`,
  `include_all_still_catches_unclaimed_devices`). An uncovered device is now
  fail-closed (NVMe logs `disabled ... no bus mastering`, no panic). **IOMMU
  enforcement on metal (vole run 15, 780a03a, c7i.metal-24xl, legacy BIOS):**
  all 8 VT-d units translating; `IOMMU: attached` 0a:00.0 (NVMe boot), 15:00.0
  (NVMe rootfs) and 32:00.0 (ENA) to domains 1-3; the negative test logged
  `IOMMU fault: ... write ... reason 0x5` and `VT-d blocked NVMe DMA to unmapped
  frame` on both NVMe controllers (the only fault lines, both expected);
  `P0 DMA pin: deferred free until last IOMMU revocation passed`; no
  `fail-closed`, no `DMA untranslated (dev mode)`. With translation on, NVMe
  rootfs mount, ENA DHCP + IMDS + internet HTTP, rustc, cargo build/test/run and
  the concurrency probe all passed. No interrupt remapping or
  ATS/PASID. `hal` can still forge frames (`from_raw`).
- The P0 box stays unchecked.

### x86-TSO litmus tests and six more unsafe modules (December 3, 2026)

**x86-TSO (herd7 7.56.3, `x86tso.cat`).** `scripts/run-litmus.sh` (step 5/6 of
`verify-unsafe.sh`) runs `scripts/litmus/*.litmus`, which mirror the shootdown's
cross-CPU accesses. Each run must match `expect.txt`, and every safety test has a
mutated twin that must be reachable, so no test passes vacuously:

| Test | Mirrors | Result | Mutation (must be reachable) |
|---|---|---|---|
| `shootdown_mp` | PTE clear, then `REQ_GEN` SeqCst store (XCHG), then ACK poll; responder reads gen, re-walks, acks the gen it read | stale walk after gen/ack observed: **Never** | `shootdown_mp_mut`: publish before PTE clear, **Sometimes** |
| `register_sb` | `register_cpu`: `ONLINE` SeqCst store (XCHG) then flush, vs. initiator PTE clear + XCHG + `is_target` load | initiator skips the AP while it walks stale: **Never** | `register_sb_mut`: `ONLINE` with Release (plain MOV), **Sometimes**. The SeqCst store is load-bearing |
| `pending_poll_mp` | `Waiter::pending` poll by a would-be initiator | **Never** | (same shape as `shootdown_mp_mut`) |
| `free_after_ack_lb` | frame reuse after ack vs. an in-flight read through the old mapping | **Never** | n/a (load buffering is forbidden by TSO) |

No ordering bug was found. Assumptions: (a) LLVM lowers a Rust SeqCst store to
`XCHG` on x86_64 and Acquire/Release to plain `MOV`. (b) The TLB is not a memory
location in `x86tso.cat`, so flush-before-ack is covered by the Kani `tlb` harnesses
and the litmus tests cover only memory ordering. (c) A page walk is modelled as an
ordinary load after the flush. IPI delivery ordering relative to prior stores
(SDM: a `WRMSR` to the x2APIC ICR is not serializing) is not relied on, because
responders read `REQ_GEN` after taking the IPI and the poll loop covers late delivery.

**Full-protocol x86-TSO proof (Kani, `tlb::tso_proofs`).** The litmus tests above
check ordering shapes only. These harnesses run the production `shootdown` and
`respond` over an operational x86-TSO machine (Owens/Sarkar/Sewell): per-CPU FIFO
store buffers with arbitrary drains, store forwarding, `XCHG` (`publish`) and
serializing `invlpg`/`mov cr3` draining the issuing CPU's buffer, a walker that reads
memory only (never a store buffer), and speculative refills right after a flush.
The initiator's PTE clear is the paging code's plain `write_volatile`.

| Harness | Property | Result |
|---|---|---|
| `prove_tso_shootdown_ack_implies_no_stale_translation` | `true` implies that the PTE clear is in memory and no target holds a stale entry, for any target set and initial ack state | proved |
| `mutant_tso_unlocked_publish_is_unsound` (`should_panic`) | if the generation is published before the PTE clear (plain `MOV`s, non-serializing flush), a stale entry survives `true` | counterexample found as required |
| `prove_tso_shootdown_live_under_fair_drain` | bounded liveness: with fair drains and IPI delivery, `shootdown` succeeds within one relax and every target acked `g` | proved |

Scope: 3 CPUs (1 initiator, 2 responders), store buffers of depth 3, unwind 5,
and up to 2 environment steps per initiator memory event. A responder body runs
atomically at a hook point. This loses no behaviour, because its only shared store
(the ack) stays buffered until an arbitrary later drain. Liveness is bounded and
assumes fairness. Finding: making only `publish` a plain Release `MOV` is still safe under TSO, because FIFO store buffers keep the earlier PTE clear ahead of `REQ_GEN`. The first mutant version was proved safe, which is how this showed up. The SeqCst `XCHG` is load-bearing only for the store-buffering shapes (`register_sb`, the `USER_CPU` scope rule). Liveness at every supported CPU count is compositional:
`prove_shootdown_live_all_cpu_counts` runs the production `shootdown` over a
symbolic count of 1..=MAX_CPUS (256) CPUs, with any initiator index, target set
and ack state. It assumes the per-CPU lemma proved by the TSO fair-drain harness:
under fairness, one round leaves `ack[c] == g` visible. A responder touches only
its own TLB and ACK slot, so the lemma holds for each CPU independently. The proof
shows that `shootdown` returns `true` after at most one fair round, every target
is acked at `g`, and no non-target is disturbed. The compositional step (the
independence of responders) is argued, not mechanized. About 730 s hosted. The TSO harnesses take about 450 s hosted.

### Entry/exit machine code: translation validation (December 3, 2026)

`scripts/verify-entry-asm.py` (step 6/6 of `verify-unsafe.sh`) builds the UEFI
image and locates every naked entry stub through the PDB publics:
`syscall_entry`, `iret_resume`, both user trampolines, `exit_to_kernel` and all 11
`isr_*`. It disassembles each stub, checks that the mnemonics match the
`naked_asm!` source and that call targets match the `sym` operands, and then
symbolically executes every path over a fail-closed x86 subset. Any unmodelled
instruction is a failure. Result after wolf's 101a0b9 (Ring 3 fault stubs with
FXSAVE, plus the 13 macro-generated `isr_exc_*` stubs): **33 contracts, 139 paths,
0 failures**. The 101a0b9 stubs did not regress. On the `user_trap` path the
checker requires that:
- the FXSAVE area is 16-byte aligned, disjoint from the PreemptFrame, and at the
  call RSP;
- the reset FP image is loaded before Rust runs;
- the user image is reloaded on every `iretq` path, except when `user_trap`
  returned nonzero after installing a new image;
- `user_trap` gets the PreemptFrame, the IDT vector, and the CPU error code
  (or 0);
- RBP survives the call.
Contracts:
- `swapgs` pairing. A GS access requires a kernel GS slot, and the NMI paths
  handle both incoming GS states.
- `sysretq` takes RCX, R11 and RSP, and every GPR, only from the frame written
  after `dispatch_syscall` or from `EntryCpu.user_rsp`. The Kani-proved
  `plan_sysret` contract (canonical RIP, sanitized RFLAGS) therefore reaches the
  `sysretq`, and no kernel value leaks. A source check confirms that
  `dispatch_syscall` cannot return without going through `plan_sysret`. The
  no-handler `-ENOSYS` early return was fixed to go through it.
- `SYSCALL_FMASK` clears IF, TF, DF, AC and NT.
- Every call into Rust has a 16-byte aligned RSP, DF=0 (`cld`) and AC=0 (`clac`
  when SMAP is on). Callees are assumed to follow the SysV contract.
- `iretq` frames are correct (CS 0x23, RFLAGS 0x202), and the trampolines zero
  the GPRs.
- Trampoline + `exit_to_kernel` composition restores the callee-saved
  registers and returns `eax = exit_code`.
- KPTI: no CR3/CR4 write exists on these paths. The kernel has no KPTI today, and
  the checker asserts that the write is absent, so adding KPTI will fail the check
  until it is modelled.

Bugs found and fixed (f70aefd, `trap.rs`): seven interrupt-gate stubs called Rust
with DF possibly set from user mode (interrupt gates do not clear DF), and
`isr_double_fault`/`isr_general_protection` called their handlers with
RSP ≡ 8 (mod 16).

Non-vacuity: `--selftest` applies 23 mutants (5 of them on the FXSAVE path) to the real instruction streams:
each `swapgs` dropped, swapped pops, `sysretq` RSP taken from the kernel stack,
missing RCX/R11 reloads, a misaligned call, a dropped `clac`/`cld`, a wrong `iretq`
CS/RFLAGS, a GPR not zeroed, and an unsaved return RSP. All are rejected,
except a dropped `cld` in `syscall_entry`, which FMASK makes correct and which is
accepted as expected.

Trusted base: the `objdump` decoder, the checker's semantics of the modelled
subset, separation between stack frames and per-CPU objects, the assumption that
GS is hostile until `swapgs`, and the CPU's SYSCALL/SYSRET/interrupt-gate
semantics. Not covered: #MC/#DB arriving between instructions, stack exhaustion,
and the AMD `sysret` SS quirk beyond the existing selector proof.

**Boar's demand-fault fast path (`paging`):** `map_4k_*` skips the shootdown only
when the replaced PTE was not present. This is sound because x86 never caches
not-present entries (SDM 4.10.2). A present-to-present change, an unmap or a
permission downgrade must still flush. This is reviewed, not proved.

**Ledger: 9 to 3 unproved modules.** The unsafe code in `pci`, `lapic`, `smp`,
`rng`, `trap` and `serial` is now driven by generic, pure protocol code that the
harnesses call directly. Kani cannot execute the raw asm/MMIO primitives
themselves, which remain trusted:

| Harness | Property |
|---|---|
| `pci::proofs::prove_probe_bar_restores_and_sizes` | BAR sizing writes all-ones only with decode off, touches only command/BAR dwords, restores both exactly and returns the true size. **Found a bug:** a 64-bit BAR of exactly 4 GiB was reported unimplemented. Fixed. |
| `pci::proofs::prove_assign_bar_decode_off_and_preserves_flags` | BAR programming happens with decode off; type bits are kept; only Memory Space is newly enabled |
| `pci::proofs::prove_msix_enable_only_sets_enable_and_mask` | Against an arbitrary (malicious) capability list: terminates, makes at most one write, and that write only sets MSI-X Enable + Function Mask |
| `pci::proofs::prove_msix_unmask_preserves_enable` | Arbitrary values on every config read. At most one write, only to the enabled, masked MSI-X header just read, clearing only Function Mask. Success requires an exact subsequent readback. A false result can mean refusal before the write **or** failure to confirm it; it does not certify rollback. Replay: `scripts/kani-harness.sh hal prove_msix_unmask_preserves_enable`. Returning true without readback failed the Kani assertion in a clean archive. This does not model physical interrupt delivery or DMA drain. |
| `pci::proofs::prove_config_address_injective` | CONFIG_ADDRESS is injective and sets no reserved bits (dev/func are now masked) |
| `lapic::proofs::prove_detect_never_leaves_x2apic` | `IA32_APIC_BASE` is never written with EXTD cleared, and EN is set afterwards |
| `lapic::proofs::prove_register_access_in_bounds` | xAPIC MMIO stays in the 4 KiB page and is aligned; x2APIC uses only MSRs 0x800..=0x83F |
| `lapic::proofs::prove_ipi_icr_ordering` | xAPIC writes ICR high before ICR low (the trigger); x2APIC does a single ICR write |
| `smp::proofs::prove_boot_page_consistent` | Every absolute operand in the AP trampoline machine code points at the right mailbox slot; code and mailbox do not overlap; GDTR/GDT descriptors are valid; SIPI vector is correct. CR3 above 4 GiB is now refused instead of silently truncated. |
| `smp::proofs::prove_ap_stack_top_in_allocation` | Each AP stack top is 16-aligned and inside its allocation |
| `rng::proofs::prove_rdrand_use_is_guarded_and_bounded` | RDRAND only runs if CPUID advertises it, at most 8 tries, and a CF=0 value never leaks (entropy quality is out of scope) |
| `trap::proofs::prove_interrupt_gate_encoding` | Handler address round-trips; selector is the production ring-0 64-bit CS; gate is present with DPL 0, interrupt type and IST <= 7 |
| `trap::proofs::prove_tss_descriptor_encoding` | TSS base/limit round-trip, type 0x89, size 104, I/O bitmap past the limit (no user port I/O) |
| `serial::proofs::prove_spcr_window_sound` / `prove_pci_and_cmdline_window_sound` | Any UART accepted from SPCR, PCI or the command line has an in-window, aligned, non-straddling, overflow-free register window. **Hardening:** SPCR dword access on a byte-stride UART is clamped to byte access. |

Still `UNPROVED` in the ledger: `e1000` (QEMU-only), `lib` (COM1/`isa-debug-exit`
port I/O, no logic) and `syscall` (naked entry/exit asm; selector/RFLAGS logic is
proved in `privilege`).

### `protect_range` shared leaves and the syscall asm boundary (December 3, 2026)

**`paging::proofs::prove_protect_range_never_makes_shared_leaf_writable`** (boar
ca7f275). The per-page body of `protect_range` is now the generic
`walk::protect_page_in`, which the harness calls directly. Starting from a
`FLAG_SHARED` leaf (read-only, as `map_4k_shared` requires), for any requested
flags the leaf is never writable afterwards. A write request unmaps it and
reports `broken` for CoW; any other request keeps the frame and the shared bit.
Mutation checks: dropping the shared check fails ("shared leaf became
writable"), and so does dropping the new flag pre-check. **Found a bug:**
`protect_range` unmapped first and ignored a failed reinstall, so flags
`checked_leaf_4k` refuses (W^X, unsupported bits) silently dropped the page and
leaked a private frame. Flags are now validated before anything is unmapped,
and a refused request leaves the mapping untouched. The `mprotect` caller only
passes `USER_RX`/`USER_RW` today, so no userspace path triggered it.

**Syscall entry/exit asm (trust boundary, audited, not proved).** Kani cannot
execute `naked_asm!`. Two host tests parse the asm text that is actually
assembled (via `include_str!`) and check it against the Rust types:
- `syscall_entry_asm_matches_frame_and_restores_user_state` checks the
  following:
  - The stack switch is the first instruction.
  - The 15 pushes produce exactly the `offset_of!` layout of `SyscallFrame`.
  - The pops mirror the pushes, with only RAX skipped (it holds the return value).
  - FXSAVE/FXRSTOR bracket the 520-byte area, and `rdi`/`rsi` point at the
    frame and FX area.
  - The user RSP is reloaded only right before `sysretq`.
  - The call is 16-byte aligned at every entry depth.
- `enter_and_exit_asm_mirror_and_scrub_kernel_registers` checks the following:
  - `exit_to_kernel` pops the callee-saved registers in the exact reverse of
    the trampoline's pushes.
  - Both sides use the same FX area.
  - The iretq frame is SS, RSP, RFLAGS, CS, RIP with RPL-3 selectors.
  - All 15 GPRs are zeroed right before `iretq`, so no kernel value reaches Ring 3.

What remains trusted: CPU semantics of `syscall`/`sysretq`/`iretq`, MSR values
(the STAR/FMASK constants are proved in `privilege`), and the `HANDLER_FN`
transmute (only ever stored from a `SyscallHandler`).

**Ledger, final state.** The 3 remaining entries are documented trust
boundaries, not missing proofs:
- `lib`: 4 constant-port instructions.
- `syscall`: asm, audited as described above.
- `e1000`: QEMU-only and never probed on metal, so out of P0 scope.

## P0 decision (2026-12-03)

**P0 is NOT closed.** The summary is in `docs/ARCHITECTURE.md` (milestones).

Full-suite evidence:

- **Last complete run:** `scripts/verify-unsafe.sh` at `b0e2d40`, KANI_JOBS=2, finished 2026-12-02 23:52.
  - Steps 1-2 passed: 19/25 unsafe modules have harnesses, and the other 6 are ledgered.
  - Kani: 76/79 SUCCESSFUL.
  - The other 3 runs (`iommu::prove_device_mapping_confined_to_domain`, `iommu::prove_unmap_revokes_device_access`, `dmar::prove_dmar_parser_panic_free_and_bounded`) were killed for running out of memory (earlyoom, rc 137). They did not fail verification.
- **Hosted reruns on 2026-12-03:** `justrust verify ... --exact` was killed for memory at about 40 s, with only 25-28 GiB available.
- **Decision on bounds:** following the coordinator, these bounds are not being weakened to fit. The 3 runs are waiting for the 64 GiB EC2 runner (`scripts/cloud-qemu.sh`).

Commits in this pass:

- dbb0924: E1000 is limited to hypervisors.
- a89db26: NVMe PRP plan proof.
- 4f0fdc7: XCR0 plan proof.
- 64867e6: user root kernel-half proof. This was a real bug fix: slot 0 kept the USER bit.
- 81ebfe5: bounded DMAR, scope parser and sorted ledger.
- b0e2d40: hwcap ledger.

Blockers and trust assumptions are listed in ARCHITECTURE.

### Snapshot seal and decode, memcg charge, PROT_NONE, shared refcounts (2026-12-03, cloud `--mem64` runner)

Kani results:

| Commit | Harness | Status | Time |
|---|---|---|---|
| 89933bc | `shared_refs::prove_step_exact` | pass | 0.06 s |
| 89933bc | `shared_refs::prove_ref_table_matches_model` | pass | 244 s |
| b85afcb | `mm::charge_accounting_matches_model` | pass | 20 s |
| 8490d2f | `paging::mapping_proofs::prove_user_none_round_trip` | pass | 19 s |
| 5fa3b40 | `mm::full_stack_bump_coalesce_never_reissues` | pass | 153 s |
| f6287f1 | iommu `prove_unmap_revokes_device_access` | pass | 211 s |
| f6287f1 | iommu `prove_device_mapping_confined_to_domain` | pass | 127 s |
| f6287f1 | `prove_ledger_exclusive` | pass | 9 s |
| (this pass) | `dmar::prove_dmar_parser_panic_free_and_bounded` | pass | 571 s |
| 130993e | kernel `prove_snapshot_decode_panic_free_and_bounded` (whole image, 40 B, unwind 42) | superseded: >45 min combined, then split v3/v2 >100 min; OOM per section at 64 GiB. Replaced by the induction below; kept under `--cfg rk_kani_long` | |
| 0f27172 | kernel `prove_snapshot_seal_open_rejects_short` | pass | 6 s |
| e8f5205 | hal `boot::prove_mem_quota_parse_sound` | pass | 0.3 s |
| (this commit) | kernel `prove_snapshot_count_le_remaining` (40 B reader, arbitrary `max`, unwind 10) | pass | 0.5 s |
| (this commit) | kernel `prove_snapshot_proc_header_step` (40 B, unwind 10) | pass | 0.9 s |
| (this commit) | kernel `prove_snapshot_file_entry_step` (40 B, unwind 42, `utf8` stubbed) | pass | 3.7 s |
| (this commit) | kernel `prove_snapshot_blob_step` (40 B, unwind 42) | pass | 1.4 s |
| (this commit) | kernel `prove_snapshot_vma_step` (40 B, unwind 42, `utf8` stubbed) | pass | 4.7 s |
| (this commit) | kernel `prove_snapshot_page_step` (40 B, unwind 10, arbitrary previous VA and `nfiles`) | pass | 4.1 s |

Step harness job: 20261204T000049-jeremy-36943-14832 (7/7 pass, incl. `prove_snapshot_seal_open_rejects_short` 9 s), code-identical to this commit.

The three iommu harnesses passed at unchanged bounds once f6287f1 replaced the ledger's `copy_within` with element loops.

**Trust assumption (HMAC-SHA256):** HMAC-SHA256 correctness is not proved by Kani.
- Since 765a3fa, `snapshot_seal.rs` uses the RustCrypto `hmac` 0.12 and `sha2` 0.10 crates (`default-features = false`, `force-soft`, because the uefi target is soft-float). The tag compare is constant-time `Mac::verify_slice` (`subtle`). The home-rolled SHA-256/HMAC is deleted.
- Correctness is trusted to the crates and checked by known-answer host tests: `sha256_known_answers` (FIPS 180 vectors plus streaming), and `hmac_rfc4231_case2_style_key` and `hmac_rfc4231_case1_and_format_stable` (RFC 4231 cases 1 and 2, key zero-padded to 32 bytes).
- The golden layout check shows the wire format is byte-identical, so the format version is not bumped. `seal_rejects_tamper_and_other_tenants` (every bit flip, every truncation, wrong tenant) also passes. All 5 host tests pass, and the uefi `run-qemu.sh` passes (cloud job 20261203T155420).
- Kani proves only the length/parse path of `open` (`prove_snapshot_seal_open_rejects_short`, pass in 6 s). A Kani round trip through the hash exceeded 50 min on 64 GiB, so tenant binding is host-tested only.

**Snapshot decode by induction (`SnapImage::decode`).** Whole-image harnesses
do not finish (symbolic-length copies inside loops), so the proof is split
over the production loop bodies, which `decode` calls directly
(`snapshot_image.rs`: `decode_proc_header`, `decode_file_entry`, `decode_blob`,
`decode_vma`, `decode_page`; no harness-only copies). Each step harness runs
one body on an arbitrary reader of up to 40 bytes:
- `prove_snapshot_count_le_remaining`: `Reader::count(max)` returns `n` only
  if `n <= max` and `n <=` bytes left after the 8-byte count.
- `prove_snapshot_{proc_header,file_entry,blob,vma,page}_step`: the body
  never panics, and on `Ok` consumes at least one byte (blob: copies fewer
  bytes than it consumed; page: VA strictly above the previous one; proc
  header: parent index `< i`, root only at `i == 0`).

Argument, for any input length `L`: every section loop is
`n = count(..)?; for _ in 0..n { push(step(r)?) }`. By the count harness
`n <=` remaining bytes `<= L`, so each section pushes at most `L` records, and
`with_capacity` is bounded by `min(n, const)`. Each step either returns `Err`
(propagated by `?`, ending decode with no panic) or strictly shrinks the
reader, so the loop cannot panic and the total records across all sections
are `<= L`. The remaining glue (magic/version check, `mono_ns`, trailing-byte
check, `Vec::push`, `BTreeMap::insert`) is straight-line safe Rust over
these results. Not covered by Kani: the page-body loop (needs >= 4128 bytes
and hashes each page with `CasDigest::of`; covered by the host tests
`every_truncation_and_trailing_byte_is_an_error` and
`corruption_is_detected_without_panicking`).

**Trust assumption (libcore UTF-8):** the `file_entry` and `vma` step harnesses
stub `snapshot_image::utf8` (a one-line wrapper over `core::str::from_utf8`)
with a nondeterministic `Ok`/`Err` whose result starts with `/` iff the input
does. This over-approximates the validator for the properties proved, so
libcore's UTF-8 validator is trusted. The unstubbed variants
(`*_step_unstubbed`) and the whole-image v3/v2 harnesses are long-running jobs
(`RUSTFLAGS="--cfg rk_kani_long"`); `vma_step` unstubbed did not finish in
2 h at 64 GiB (no verdict).

**Infra note:** on the 30 GiB cloud runner, `RK_IMAGE=rk-kani` fails its docker build (rc 98). All of these runs used `--mem64`.

### Frame capability closure and allocator-to-teardown lifecycle (2026-12-03)

**P0.1: no safe forgery or retargeting of frame handles.** `PhysFrame::addr`
and `SharedFrame::addr` were `pub` fields, so safe kernel code could take an
owned token and rewrite it to name any frame (kernel image, page table,
another tenant) before `map_4k`/`dealloc_frame`/`write_frame`. Both fields are
now `pub(crate)` with a read-only `addr()` getter. Outside `hal` a frame token
can only be minted by the allocator (`alloc_frame`, `alloc_frame_charged`,
`alloc_contiguous`) or HAL unmap paths, cannot be cloned/copied, constructed
or retargeted. Evidence is the type system, checked by `compile_fail` doctests
on `PhysFrame` (struct literal, `new`, move-duplicate, `clone`, field write)
and `SharedFrame` (field write); `justrust test -p hal --doc` passes. Kani
cannot express "no safe program compiles", so this part is a typing argument,
not a CBMC proof. Remaining forgery is HAL-internal only (`from_raw`/`alias`
in `paging`, `pagebuf`, `nvme`, `heap_guard_selftest`, DMA bookkeeping).

**P0.2: zero-before-exposure is now enforced by the HAL, not callers.** Every
public allocation path goes through `mm::scrub_before_exposure`, which zeroes
each issued frame (after the allocator lock drops) before the token is
returned. Kernel callers that still call `zero_frame` after allocating now
zero twice (a later cleanup can drop those calls). The TLB-ack reclaim
decision of `unmap_4k_entry` and `unmap_owned_range` is factored into the
pure `paging::reclaim_leaf`, which only reclaims after an acknowledged
shootdown.

| Harness | Property (production code) | Time |
|---|---|---|
| `mm::proofs::frame_lifecycle_zeroed_unique_and_tlb_safe` | Production bitmap allocator + `scrub_before_exposure` + map (token consumed by a leaf) + tenant stores/loads + unmap via `reclaim_leaf` with a symbolic shootdown ack + `try_dealloc_frame`. 2 tenants, 3 frames with arbitrary initial contents, 7 arbitrary steps (unwind 9). A frame is zero when first exposed, never issued while mapped or while a stale translation may reach it, a tenant never reads another tenant's bytes, and a frame is returned only after leaf clear + ack. Mutations: no-op scrub FAILS ("exposed a dirty frame"); ignoring `acked` in `reclaim_leaf` FAILS ("freed a frame a stale TLB may reach"). | 13 s |
| `mm::proofs::boot_map_normalization_exact` | Production `FrameAllocator::init_from_boot_info` on a fully symbolic BootInfo (all `MAX_MEMORY_REGIONS` regions with arbitrary start/len, arbitrary count; unwind 6). Normalized regions are page-aligned, sorted, disjoint, sum consistently, and a page is in the output iff it was a whole page of usable RAM in the input: the boot-region normalizer never invents or drops RAM, so it is a sound PhysFrame mint source (P0.1). Hosted (16 GiB cap) OOMs; run on the cloud-qemu `--mem64` rk-kani runner. | 1694 s (mem64, r8i.2xlarge) |
| `mm::smp_proofs::frame_alloc_lock_tso_*` (mutex_and_no_double_issue, unlocked_with_revalidation) | Frame allocator `SpinLock` under x86-TSO (per-CPU FIFO store buffers with forwarding, nondeterministic drains; acquire = `lock cmpxchg` drain + atomic RMW, release = buffered store; core copied from koala's `tlb::tso_proofs`). N=2 CPUs, SB=3, 2-frame bitmap, each CPU runs an alloc and a free critical section, 18 arbitrary interleaved steps (unwind 19). Mutual exclusion; a frame is never issued to both CPUs; a lock holder never sees a held frame as free; `unlocked()` callers that re-validate stay safe while the other CPU runs whole sections in the window. Mutants: plain load-then-store acquire FAILS (mutex + visibility); caching the pick across `unlocked()` without re-validation FAILS ("frame issued to two CPUs"). Verified at 7bf4f7d899e40e11a65d92c911b880a923cfac0f. | 306 s + 571 s; mutants 217 s + 501 s (mem64) |
| `mm::proofs::bitmap_recycler_never_double_allocates` | Re-run unchanged, passes. | ~110 s |

Run with `justrust verify -p hal --harness ...` on the hosted runner (Kani
0.68.0, jobs capped to 1 at 30 GiB per harness), not on the laptop.
Generalization: the bitmap recycler treats frames independently by index, so
3 frames and 2 tenants cover every pairwise alias/reuse interleaving of one
frame among owners. Still open: SMP/IRQ lock protocol proof, BootInfo
normalization proof, HAL-internal `from_raw` call sites, and the shared
(CAS) leaf path in this lifecycle (covered separately by the `shared_refs`
harnesses).

### Pin gate and DMA pin table refinement (2026-12-11, branch `codev/p0-closure`)

Two places where a verified model was not the code that runs were closed.
Both replays are focused (`scripts/verify-verus.sh --roots ...`, Verus
0.2026.11.29.f823b28, laptop), not the full mem64 gate.

**Pinning during kernel access (P0.4 item 3).** `usercopy_remap` proved that
a pinned copy only touches this address space's frames, assuming the
shootdown `Ack` happens only while the copier is unpinned. The production
decisions behind that assumption are now one verified file,
`crates/hal/src/tlb_pin.rs`: `pin_slot` (the counter `pinned_usercopy`
raises; in range, and the CPU's own slot for every real CPU index),
`may_answer` (used by `handle_ipi`) and `pinned_at` (used by
`X86Waiter::pinned`, so also `service_pending` and the initiator's wait
loop), with `pinned_at` the exact complement of `may_answer` on real CPUs.
`usercopy_remap::lemma_production_ack_unpinned` composes them with the event
model: a production answer implies `enabled(s, Ev::Ack)`, at any nesting
depth. Root `crates/hal/verus/usercopy_remap.rs`: 11 verified, 10 mutants
killed (5 new: pin raises slot 0, every pin lands in the last slot,
`handle_ipi` ignores the counter, out-of-range CPU reported pinned, spec
answer condition ignores the counter). `scripts/verify-shootdown-sites.py`
now also requires that `PINNED` is changed only by `pinned_usercopy` at
`pin_slot` and read only through `may_answer`/`pinned_at` at the CPU's own
index (15 mutants killed, 4 new). Trusted: SC atomics, `self_index` stable
with IRQs off, counter never wraps, NMIs do not answer shootdowns.

**DMA cutoff (P0.6, DMA-1).** `crates/hal/src/dma_pins.rs` was documented as
"compiled by rustc into `hal`" but was not a module of `hal`: the allocator
ran its own copy of the pin table plus a `u16` bucket filter that no proof
covered. A wrong bucket count makes `is_dma_pinned` say "unpinned" for a
frame a device can still write, so `try_dealloc_frame` would free it and
`iommu::granted` would drop it. The module is now compiled in and
`FrameAllocator` uses only `find_b`, `pin_b`, `unpin_b` and `defer_free_b`.
They carry an exact counting invariant `bwf` (each bucket equals the number
of live slots hashing to it, table <= `u16::MAX` slots so no wrap), proved for
any table size, bucket count and history; `find_b` is exactly `find`, so the
filter never hides a pin; `pin_b`/`unpin_b` change pinnedness only for their
own frame, and `unpin_b` leaves the frame pinned iff mappings remain.
`pin`'s `Incremented` postcondition was strengthened (prior count below
`u32::MAX`). Root `crates/hal/verus/dma_pins.rs`: 20 verified, 6 mutants
killed (it had none before: filter `<= 1`, uncounted insert, release keeps
the count, decrement of a neighbour's bucket, count wraps, early release with
a second mapping outstanding). `scripts/verify-dma-sites.py` forbids any
direct indexing, iteration or assignment of `dma_pins`/`pin_buckets`/
`pins_hw` and requires `find_b` in `pin_slot` and `coalesce_into_bump`
(12 mutants killed, 3 new). Host: `justrust test -p hal --lib` 261 passed;
UEFI `cargo check` unchanged at 8 pre-existing warnings. No QEMU or `.metal`
rerun was done for this refactor.

Closure checklist effect: no box is checked. These narrow the open
"synchronization" part of the usercopy criterion and the "buffer ownership"
part of the DMA criterion. Still open there: the SC-atomics and NMI premises,
IOTLB coherence beyond `hw::unmap`'s reported result, and `.metal` reruns.

### #DB on IST1 and cross-CPU destroy refusal (2026-12-11, branch `codev/k-p0`)

**Privilege transitions: #DB on kernel entry (CVE-2018-8897 class).** A #DB
that MOV SS / POP SS holds over SYSCALL, INT n or a faulting instruction is
delivered at CPL 0 at the first instruction of that entry, before
`syscall_entry` switches off the user RSP and before any `swapgs`. Vector 1 was
an ordinary non-IST gate: on a CPU that holds the single-step (reported for AMD;
the c8a `.metal` target is AMD; not reproduced here) a Ring 3 `pushf/or TF/popf; mov ss; syscall`
made the CPU push a Ring 0 frame at the user-chosen RSP (a kernel write at an
attacker address) and then took the FATAL kernel-mode exception path. Data
breakpoints are never armed (`debugreg`), the kernel never runs with TF
(`SYSCALL_FMASK`, interrupt gates), so TF and INT1 are the only #DB sources
Ring 3 controls. Fix (`trap.rs`):

- vector 1 is `isr_db` on IST1 (shared with #DF, which never returns);
- Ring 0 #DB: paranoid KPTI entry, the trap is dropped (TF cleared in the
  frame, RIP/RSP recorded), GS never touched;
- Ring 3 #DB: frame and RAX are moved to the top of the RSP0 stack (empty while
  Ring 3 runs, the place the CPU would have pushed it) under any CR3, then
  `jmp isr_exc_db`, the existing user path (SIGTRAP);
- a #DB at `isr_db`'s own first instruction (a held trap over INT1 that
  overwrote the outer Ring 3 frame on IST1) kills the task from the RSP0 stack
  with a paranoid kernel GS instead of looping or panicking;
- `publish_db_rsp0` stores each CPU's proved RSP0 slot in IST1 slot word 3
  next to every `record_slots` (BSP and AP).

Evidence:

| Check | Result |
|---|---|
| `scripts/verify-entry-asm.py` new `isr_db` contract: tail jump only to `isr_exc_db` with RSP = R0-40, the five frame words equal to the hardware frame, all GPRs and the GS pair unchanged, CR3 untouched under any entry CR3, only the IST1/RSP0 top pages touched; Ring 0 paths restore the entry CR3; the kill path runs on a kernel GS with an aligned call. New axiom `ax_db_rsp0` (TS+24 is this CPU's RSP0 TSS value) with source premises (`publish_db_rsp0` stores `slots.1`, called with both slot records, gate is `isr_db` on IST1) | 40 contracts, 681 paths, 0 failures (`--build`, release image of this branch) |
| `verify-entry-asm.py --selftest` | 50 binary mutants + 8 premise mutants rejected, including 6 new `isr_db` mutants (frame word dropped, RAX not restored, frame moved into the IST1 slot block, wrong exit CR3, kill without kernel GS, Ring 0 RAX clobber) and 3 premise mutants (slot word 3 holds IST1, AP never publishes RSP0, gate without IST) |
| QEMU KVM (Intel Panther Lake host, `run-qemu.sh`, KPTI on) | `P0.5 #DB Ring 0 drop: ok=true` (single-stepped `jmp` to an entry taken on IST1, dropped, resumed); `usertest-db-entry` (TF+SYSCALL, TF+MOV SS+SYSCALL, TF+MOV SS+INT3, MOV SS+INT1) status 0, three user SIGTRAPs delivered through the RSP0 relocation; suite rc=0 |

Before the fix the same fixture also passed on this Intel host (observed: no Ring 0
#DB, consistent with Intel suppressing the single-step after MOV SS), so the AMD path is covered by the contract and
the Ring 0 selftest, not by a hardware reproduction. Trusted: the CPU's #DB
delivery semantics, that #DF never returns (it shares IST1), that the RSP0 top
is unused while Ring 3 runs. Open: #MC still has no IST (a machine check at
`syscall_entry` would push on the user RSP), AMD `.metal` run.

**Teardown: a root another CPU still has loaded is never destroyed.**
`destroy_user_pml4`'s `RootAt::clear` ("no CPU starts a new walk of the
root") only checked this CPU's CR3 and the serialized-fork child; other CPUs
were covered by the kernel's lease/idle protocol (`lease::left`, the AP idle
switch to the kernel root), not by the HAL. Now `write_cr3` (and the IPI
kernel-root adoption) records each CPU's root in `tlb::LOADED` inside the same
IF=0 section as the CR3 write, and `clear` refuses (the tree is leaked, counted)
unless Verus `tlb_retire::root_unloaded` finds no CPU recording the root. A CPU
that recorded another root but has not yet executed its CR3 write cannot
acknowledge the following full shootdown (IF=0), so `retire_tree` still frees
nothing a walker can reach.

| Check | Result |
|---|---|
| Verus `root_unloaded` (`r == forall c. loaded[c] != root`, any CPU count), root `crates/hal/verus/tlb_retire.rs` | 14 verified; 2 new mutants killed (CPU 0 skipped, last CPU skipped) plus the 7 existing |
| `verify-frame-release-sites.py`: `RootAt::clear` must refuse via `root_unloaded_everywhere`, `write_cr3` must record before the CR3 write | 2 new structural mutants killed |
| QEMU: `destroy_loaded_selftest` (fresh root recorded by an unused CPU slot is refused, destroyed once unrecorded); end-of-suite audit `0 address-space destroys refused` beyond the selftest | `refused=true, destroyed after unload=true`, audit 0, rc=0; also `run-qemu-smp4-entry.sh` and `run-qemu-smp4-leases.sh` (APs running leased Ring 3 threads) rc=0 with audit 0 |
| Host `justrust test -p hal --lib` | passes (new `root_unloaded_scans_every_cpu`) |

Trusted: SeqCst atomics, CPU indices from `self_index` (an unregistered CPU
reports slot 0), and that the kernel does not hand a dying root to a CPU after
the check (a protocol violation this check cannot see).

Closure checklist effect: no box is checked. The entry/return box still lacks
#MC on IST, the `switch_context_raw` asm and an AMD `.metal` run; the teardown
composition box still rests on the trusted premises above, the IOTLB and the
kernel-side release-by-ownership argument (`PROOF-COVERAGE.md`, tenant
destruction row).
