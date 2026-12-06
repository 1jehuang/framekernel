# Verification status, 2026-12-06 UTC

**No tier (P0 through P3) is closed.** The [coverage scorecard](PROOF-COVERAGE.md) has 49 safety rows: 37 labelled PROVED, often only for the named logic, and 12 PARTIAL. These are rows, not a percentage of instructions, invariants, or kernel paths. Some rows group many modules; the scorecard is historical evidence, not a fresh run of all checkers. The [roadmap](VERIFICATION-ROADMAP.md) separately lists 35 unchecked and five checked tasks. All seven [P0 closure criteria](P0-VERIFICATION.md#closure-checklist) are unchecked. The lists overlap and must not be added together.

| Area | What can be claimed | What blocks closure |
|---|---|---|
| P0 memory and privilege | Implementation-level proofs for page/usercopy decisions, PCID reuse and shootdown logic. `4c80ad0` adds the production root-filter decision (broadcast/kernel roots never narrowed). | Mapping lifetimes during access, root publication through the pinned CR3 load, actual privilege transitions, DMA revocation and complete teardown. |
| P1 authority and quotas | Specific pathwalk, namespace view and charge decisions proved. `7ec7987` covers numeric cpu.weight admission. | Every-path composition, object and secret isolation; a validated weight does not imply scheduler fairness. |
| P2 concurrency and snapshots | Protocol proofs, bounded concurrency checks and snapshot reader proofs have different scopes. | Complete freeze/restore composition, concurrent shared writeback and mapper coverage. |
| P3 availability and cost | H1–H9 carry named cost proofs; individual syscall cost tests are not universal latency proofs. | H10 exact IPI count, snapshot O(1), idle BSP work, dispatcher-wide no-panic and scheduler progress. |

## Assembly evidence

* BIOS: rechecked the ELF extracted from `target/rust-kernel-bios.img` (SHA-256 `ed64f27a290a4a51a6693a2131ed3eb31f8268c5566da9deb65a631e3f7deefa`) with the working-tree `scripts/verify-bios-lean.sh`. Linked handoff passed the axiom audit, nine corrupt code/descriptor controls and five invalid layouts. A separate pre-fixup artifact was correctly rejected. See [assumptions](BIOS-BOOT-PROOF.md). This does not validate UEFI firmware or hardware.
* UEFI: `cf105c2` checks the boot CPU stack handoff, not `ExitBootServices` or interrupt entry. `8267d92` strengthens the separate source contract against deleted and duplicate blocks; this lint is not a proof.
* Usercopy: `python3 scripts/verify-usercopy-asm-lean.py UNSTRIPPED_KERNEL_ELF` passed on the same disk-resident ELF. For **any completed prefix**, including zero and the full length, destination bytes in the prefix equal the original source and every other byte is unchanged. Both real symbol bodies decode, and 13 single-byte mutations do not. This assumes DF=0, ordinary stable memory, disjoint non-wrapping spans without physical aliases, and the restricted x86 interpretation. Not proved: fault dispatch, SMAP windows, register/stack effects of return, or concurrency with remapping.
* vDSO: `adeddbd` proves the post-`read_ns` portion of the embedded `__vdso_time`: for any 64-bit nanosecond result it returns whole seconds and issues a result store only for a non-null pointer. `scripts/verify-vdso-time-lean.sh` reproduced the embedded binary byte-for-byte and the Lean check passed. The clock read and whether a user pointer is writable are not certified.
* Assembly outside those paths is not covered by these theorems. Priorities include syscall/trap entry and exit, context and XSAVE restore, AP startup, and privileged MMU/TLB operations. Source pins, disassembly checks, and emulator runs are complementary, not Lean proofs.

Use focused Verus roots with mutation controls for pure decisions, or Lean against linked bytes for instruction sequences. Run expensive concurrency and hardware checks where the missing premise is ordering, lifetime or device behavior, rather than rerunning bounded arithmetic to claim whole-system closure.
