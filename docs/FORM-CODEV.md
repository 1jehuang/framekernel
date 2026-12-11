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
| G1 | HAL leaves without Miri/Kani or rustc trust | x86-64 backend with `compile_correct` against the `X86*` models (M3.1) | open |
| G2 | Link `Sys` leaves into `crates/hal` | Relocatable ELF `.o`, SysV ABI wrapper proof: callee-saved regs and stack preserved (M3.2) | open |
| G3 | Verus callers use FormLang theorems | Generated `extern "C"` + Verus `external_body` spec, ledgered `Contract` (M3.3) | open |
| G4 | Frame copy / frame zero | `bulkCopy`, frame zero as first leaves, `form-leaf` feature, differential test (M3.4-5) | open |
| G5 | Page-table entry write/clear | Page-table model in `Sys` (M2.5) | open |
| G6 | Usercopy with fault recovery | Fault outcome in `Failure.lean`, fixup-table entry in `.o` (M3.7) | open |
| G7 | Port I/O, MMIO | MMIO/port intrinsics with device specs (M2.1) | open |
| G8 | Concurrent writeback, scheduler liveness | x86-TSO with locked RMW (M4) | open |
