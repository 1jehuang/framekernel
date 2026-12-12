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
| G1 | HAL leaves without Miri/Kani or rustc trust | x86-64 backend with `compile_correct` against the `X86*` models (M3.1) | done (form-lang `FormLang/Backend/X64*.lean`): `X64.compile_correct` proved, data instrs are `X86.step`, subset li/add/sub/ld/st/bz/jmp; `scripts/x64-obj.sh` observed 20000/20000 `bulkCopy` cases on host x86-64. Open: proved encoder, `fence`, full-ISA lowering |
| G2 | Link `Sys` leaves into `crates/hal` | Relocatable ELF `.o`, SysV ABI wrapper proof: callee-saved regs and stack preserved (M3.2) | done (form-lang): `lake exe x64obj` emits ET_REL `form_bulk_copy.o` (readelf/objdump clean, links with cc); `X64.wrapper_correct`/`wrapper_sysv` proved (rbx rbp r12-r15, rsp, return address, DF; exact count 7+n+6). Open: linking into `crates/hal` (G3/G4) |
| G3 | Verus callers use FormLang theorems | Generated `extern "C"` + Verus `external_body` spec, ledgered `Contract` (M3.3) | kernel side done: `hal::form_leaf::copy_words` states `bulkCopy_spec` as an `external_body` Verus spec, verified callers + mutants (`crates/hal/verus/form_leaf.rs`). FormLang side open: generate the decl/spec from the theorem |
| G4 | Frame copy / frame zero | `bulkCopy`, frame zero as first leaves, `form-leaf` feature, differential test (M3.4-5) | done end to end: with `form-leaf`, `hal/build.rs` runs form-lang `scripts/x64-obj.sh` (or `$RK_FORM_LEAF_DIR`, or prebuilt `target/form-leaf`), converts ELF to pe-x86-64 for UEFI, links `form_bulk_copy`/`form_frame_zero`; `hal::form_leaf` shims pointers to word indices (`addr / 8`) via `extern "sysv64"`; `mm::copy_frame`/`zero_frame` use them. Differential test + 3 shim mutants killed; QEMU boot with `FEATURES=hal/form-leaf` passes. Exit-35 root cause: `extern "C"` is the MS x64 ABI on `x86_64-unknown-uefi`, so the SysV leaf read garbage `rdi` and #GP'd at its first store (see G16, G17) |
| G5 | Page-table entry write/clear | Page-table model in `Sys` (M2.5) | FormLang side done (`Sys/X86Pte.lean`: PTE write/clear + `invlpg`, exact cost, stale-TLB witness). Kernel use pending |
| G6 | Usercopy with fault recovery | Fault outcome in `Failure.lean`, fixup-table entry in `.o` (M3.7) | partial: `Failure.lean` `Fixup`, `copy_from_user` contract, `Hardware/UserCopy.lean`. `.o` fixup entry open (needs G2) |
| G7 | Port I/O, MMIO | MMIO/port intrinsics with device specs (M2.1) | FormLang experiment done (branch `codev/g7-g13-g14-dev`, `Experiments/X86PortMmio`): width/alignment-checked port and MMIO intrinsics, relational versioned device specs, 16550 polled `putc` proved for every allowed world, read/write merging shown unsound. Open: lowering into `Sys`/backend, kernel use |
| G8 | Concurrent writeback, scheduler liveness | x86-TSO with locked RMW (M4) | partial: FormLang `Sys/Tso.lean` models TSO buffers, `mfence`, locked `xchg`/`cmpxchg`/`xadd` for straight-line `Sys` threads, SB/MP/LB/IRIW proved over all executions. Open: SC reduction, fence checker, fairness/liveness, locked RMW in `Stmt` lowering, framekernel primitive proofs |
| G9 | CR0/CR3/CR4, MSRs, `lidt`/`ltr`, `swapgs`, `sti`/`cli`/`hlt`, `invlpg`/`invpcid` (`paging`, `tlb`, `syscall_msr`, `percpu`, `mitigation`, `smp`) | Privileged system-register state in `Sys` with per-instruction specs, ring-0 only | open |
| G10 | Byte and sub-word accesses: `u8` usercopy, DMA buffers, 8/16/32-bit MMIO and descriptors (`uaccess`, `nvme`, `ena`, `e1000`, `mm::write_frame`) | Byte-addressed memory with access widths and alignment; word programs (`bulkCopy`) lowered to 8-byte strides | partial: `Experiments/ByteMem.lean` widths+alignment, `bulkCopy8_spec`, `frameZero_spec` (exact cost). Generic lowering and ISA compile open |
| G11 | Trap/syscall entry stubs and context switch (`global_asm!`/naked fns in `trap`, `syscall`, `context`: `iretq`, `sysretq`, `swapgs`, stack switch) | Non-returning entry/exit procedures over an interrupt frame, with a callee contract that is not SysV | FormLang experiment done (branch `codev/g11-g12-g15-trap`, `Experiments/X86Trap`): `NR` procedures end in `iretq`/`sysretq` by construction; non-SysV body contract `KBody`; `irq_roundtrip` (all GPRs, RSP/RIP/RFLAGS/CS/SS/GS restored, CPL 3) and `syscall_roundtrip` (never #GP in ring 0) proved; counterexamples: frame clause needed (`sysret_frame_needed`), missing exit `swapgs` leaks kernel GS, CPL-dropping exit is not SysV. Open: IST/NMI/nested entry, link to `Sys`/backend, kernel use |
| G12 | XSAVE/XSAVEC/XRSTOR, FXSAVE (`xstate`, `context`) | Opaque extended-state area of CPUID-determined size, save/restore round-trip spec | FormLang experiment done (`Experiments/X86Xsave`): area opaque behind a `Layout` (size per RFBM covers standard and XSAVEC) with two SDM laws incl. init optimization; `roundtrip`, `switch_roundtrip`, frame lemmas proved for every layout; laws satisfiable (`toy`); corruption and misalignment counterexamples. Open: XSAVEOPT/XSAVES, CPUID leaf 0DH execution, kernel use |
| G13 | `rdrand`/`rdseed`, `rdtscp`, `cpuid`, `xgetbv` (`rng`, `cost_profile`, `hwcap`, `lapic`) | Environment-oracle instructions with nondeterministic results and failure/retry outcomes | FormLang experiment done (`Experiments/X86Oracle`): SDM-valid worlds, RDRAND/RDSEED failure + bounded retry (`no_retry_bound`: no budget suffices), RDTSCP monotone only under invariant TSC, CPUID-guarded XGETBV never #UDs. Open: per-leaf CPUID contents, backend, kernel use |
| G14 | Device-visible memory ordering: DMA descriptor publish, `sfence`, `clflush`, volatile ring indices (`nvme`, `ena`, `e1000`, `iommu`) | Device as a memory observer: store-to-device visibility and fence semantics (extends G7, precedes G8) | partial (`Experiments/X86DeviceObserver`): single-CPU WB/WC/non-snooped publish litmus proved over all runs; WC needs SFENCE, non-snooped DMA needs CLFLUSH, SFENCE alone insufficient. Open: general publish theorem, CLFLUSHOPT/CLWB/MFENCE, multi-CPU, kernel use |
| G15 | Speculation barriers: `lfence`, `verw`, IBPB/flush via MSR (`nospec`, `mitigation`) | Microarchitectural-state effects in the cost/security model, so barrier placement is provable, not just functional no-ops | FormLang experiment done (`Experiments/X86Spec`): barriers architecturally erasable (`arch_erase`) yet `ni_exit_verw` proves noninterference for every world with `MD_CLEAR`; leaks without `VERW`, without `MD_CLEAR`, unfenced bounds check, no IBPB; `VERW`/IBPB lower bounds over all programs, placement cost = 1 `VERW` + 1 IBPB (resource counts, not cycles). Open: other channels (RSB, BHI, L1TF), `Sys` integration, kernel use |
| G16 | Emitted leaf ABI must be checkable by the caller (exit-35 boot: SysV leaf called with MS x64 ABI) | `.o` carries its calling convention (and arity) in a form the kernel build can check, or a generated Rust decl with `extern "sysv64"` (ties to G3) | open (FormLang). Kernel side: hand-written `extern "sysv64"` decl |
| G17 | Leaf object format and addressing for UEFI kernels | PE/COFF output (or documented objcopy path) and byte-pointer arguments instead of word indices `addr / 8` over base-0 memory; `frameZero` taking `n` like `bulkCopy` | open (FormLang). Kernel side: `objcopy -O pe-x86-64`, `/ 8` shim, `n == FRAME_WORDS` only for the zero leaf |
