# Per-root TLB shootdown scope (7b14000)

## What it does

Each CPU records the user page-table roots it may cache translations for in
`tlb::rootset`: 4 slots per CPU, plus an overflow flag. A set overflow flag
means "target this CPU for every root". `note_cr3` (called from `write_cr3`,
before the CR3 load) records the root. A CPU's slots are pruned only after a
full flush on that CPU and when the CPU comes online. A shootdown for root `R`
skips any remote CPU where `holds(R)` is false.

Current users:
- `cow_downgrade_flush(root)` after a CoW fork marks the parent read-only. If
  the root is 0 or the kernel root, it falls back to every user CPU.
- `cow_break_commit(va, old)` flushes `va` for the faulting CPU's current root.

## Soundness conditions

- Every CR3 load of a user root must go through `note_cr3`. Audited on main:
  - `write_cr3` calls `note_cr3`.
  - The KPTI entry/exit stubs only load the per-CPU published (kernel, user)
    pair, which is published together with `write_cr3`.
  - The AP trampoline and the responder load the kernel root, which is never a
    scoped target.
- The caller must pass the root it actually edited. `read_cr3()` is correct
  only when the edited address space is the current one. That holds for CoW
  break by construction. Other address spaces (teardown, exec, loader,
  `process_vm_*`, ptrace) must pass their own root or use the unscoped flush.
- Proved: Kani `prove_root_scope_skip_is_sound` (bounded model, cover
  satisfied). Host tests: `rootset_tests`. QEMU selftest: a root no CPU has
  loaded interrupts nobody.

## Measured effect (QEMU, -smp 2, n=10 interleaved)

Same build both ways, switched at compile time with `RK_TLB_UNSCOPED`
(measurement only). The counter is shootdown IPIs per workload.
run-qemu-rustc + run-qemu-forkrss, 40/40 runs rc=0.

| Workload | Unscoped | Scoped |
|---|---|---|
| fork_private (CoW fork) | 105 | 59 (-44%, same in every run) |
| vfork_accept | 81 | 81 |
| 40-concurrency (concurrency_probe) | 107 | 107 |
| cargo-fixture | 55 | 55 |
| /bin/cargo, mean of 40 samples | 2051 | 1886 (ranges overlap, no claimed change) |

Conclusion: the only measurable saving is on CoW fork. With 2 vCPUs there is
at most one remote CPU to skip. Not yet measured: -smp 8 and metal. That
rerun is planned after SMP3b lands.

Rerun with the round-interleaved qbench (5bd5814, 5 rounds, cd0f4cc vs its
parent 8fbb5ce): rustc_version -32.6% wall cycles, CI95 [-45.8,-23.8], n=40.
"Nothing else measurable" is therefore revised. See docs/PERF.md
"Re-measurement with the round-interleaved harness".
