# Verification Roadmap: P0 to P3

This is the ordered list of what `rust-kernel` intends to formally verify. Each
tier depends on the ones before it. A higher tier's proofs only mean something
once the lower tiers hold, because a HAL soundness bug can undermine every safe
Rust policy above it.

**Rule for every tier:** proofs must cover the production operations that
actually run, not disconnected models. Use the evidence vocabulary in
[P0-VERIFICATION.md](P0-VERIFICATION.md#evidence-and-status-vocabulary)
(implementation helper, bounded implementation, abstract/model, test only,
missing). Name the production function each proof covers, and record revision,
tool versions, bounds and assumptions.

**Status: no tier is verified.** Report individual harness results by name. Do
not report any tier as verified until its closure checklist passes.

| Tier | Theme | Goal | Detailed ledger | Status |
|------|-------|------|-----------------|--------|
| P0 | Memory and privilege isolation | A tenant cannot read or modify kernel memory or another tenant's memory | [P0-VERIFICATION.md](P0-VERIFICATION.md) | Partial, open |
| P1 | Tenant authorization and resource containment | No cross-tenant access and no resource-limit bypass | This file | Mostly missing |
| P2 | Concurrency and snapshot correctness | Isolation survives races, forks and restores | This file | Mostly missing |
| P3 | Availability and efficiency | Bounded resources, guaranteed progress, proven cost bounds | This file | Missing |

## P0: Memory and privilege isolation

Tracked in full in [P0-VERIFICATION.md](P0-VERIFICATION.md), sub-areas P0.1
(ownership and safe HAL boundary) through P0.6 (DMA/IOMMU).

## P1: Tenant authorization and resource containment

Depends on P0. Safe Rust can still open the wrong tenant's file or mischarge a
quota even when memory isolation is perfect.

### P1.1: VFS path resolution and root containment

- [ ] Prove production path resolution (`crates/kernel/src/vfs.rs`) never
      escapes the tenant root through `..`, absolute paths, repeated slashes,
      empty components or overlong names.
- [ ] Prove symlink resolution stays contained, including absolute targets,
      chains, loops (`ELOOP`) and dangling links.
- [ ] Cover `*at` syscalls with `dirfd`, including `AT_FDCWD` and fds opened
      before a root change.
- [ ] Hostile-path regression tests in QEMU.

### P1.2: Mount and user namespaces

- [ ] Prove bwrap-style bind mounts expose only the requested subtrees with the
      requested flags (read-only, nosuid, nodev).
- [ ] Prove mount propagation and unmount cannot reveal host or other-tenant
      paths.
- [ ] Prove uid/gid mapping cannot grant privileges outside the tenant.

### P1.3: Object ownership (PID, FD, IPC)

- [ ] Prove `kill`, `wait`, `ptrace`-like operations and `/proc/<pid>` only reach
      processes in the same tenant.
- [ ] Prove FD tables are per-process, fd inheritance across fork/exec respects
      `O_CLOEXEC`, and a closed or reused fd number never reaches another object.
- [ ] Prove pipes, sockets and futex keys are not addressable across tenants.

### P1.4: Quota charging

- Existing harness (not a completed item) `prove_quota_accounting_no_overflow_or_bypass`
      (`crates/kernel/src/proofs.rs`). Scope still to be reviewed:
      confirm whether it calls production charging code or a model.
- [ ] Prove memory, PID, FD and disk-delta quotas are charged at creation time on
      every allocation path, refunded exactly once on success, failure and
      cleanup, and never go negative or overflow.
- [ ] Prove a failed allocation partway through rolls back every charge it made.

### P1.5: Secrets and control-plane separation

- [ ] Prove model credentials and control-plane secrets are never mapped into a
      tenant address space or reachable through a tenant VFS mount.

### P1 closure checklist

- [ ] Containment and ownership proofs connected to production VFS, process and
      fd code.
- [ ] Quota conservation proved across success, failure and cleanup paths.
- [ ] QEMU hostile-input tests for paths, symlinks, mounts, signals and fds.

## P2: Concurrency and snapshot correctness

Depends on P0 and P1. Today most proofs treat concurrency sequentially, which
does not cover SMP or interrupt interleavings.

### P2.1: Locks and object lifetimes

- [ ] Prove kernel locks and the interrupt-disable protocol serialize every shared
      access on SMP, with an explicit memory model.
- [ ] Prove no use-after-free of processes, files, address spaces or frames when
      another CPU or an interrupt is still using them.

### P2.2: Scheduler tenant separation

- Existing harness (not a completed item) `prove_smt_pairing_never_mixes_tenants`. Scope still to be
      reviewed: confirm whether it covers the production scheduler.
- [ ] Prove the production scheduler never runs two tenants on sibling SMT
      threads, and issues IBPB/VERW on every cross-tenant switch.

### P2.3: Futex and wakeups

- [ ] Prove futex wait/wake has no lost wakeups, no cross-tenant wakeups, and
      correct behavior when the underlying page is unmapped or CoW-copied.

### P2.4: Snapshot, fork and restore

- [ ] Prove snapshot write isolation: after a snapshot or fork, writes on one side
      are never visible on the other (CoW overlay and page-level CoW).
- [ ] Prove devices are quiesced (no DMA in flight) before freeze and after thaw.
- Existing harness (not a completed item) `prove_snapshot_clock_resync_monotonic`. Scope still to be
      reviewed.
- [ ] Prove clocks resync on thaw without going backwards on any path.
- [ ] Prove the kernel CSPRNG is reseeded on fork and restore before **every**
      return to userspace, with no path that skips it.

### P2 closure checklist

- [ ] Concurrency proofs use an explicit SMP and interrupt model, not sequential
      execution.
- [ ] Snapshot, fork and restore isolation proved on production code.
- [ ] Multi-CPU adversarial QEMU tests and AWS `.metal` runs pass.

## P3: Availability and efficiency

Depends on P0 to P2. These are the performance and robustness guarantees.

### P3.1: Malformed input never crashes the kernel

- [ ] Prove syscall, ELF loader, tar/rootfs and network parsers return the Linux
      errno or signal on every malformed input and never panic.
- [ ] Keep fuzz targets (`crates/kernel/src/fuzz_tests.rs`) running alongside
      proofs. Fuzzing is evidence, not proof.

### P3.2: Bounded resource use and cleanup

- [ ] Prove every tenant-triggerable allocation is bounded by a quota.
- [ ] Prove process exit and tenant teardown release every frame, fd and kernel
      object (no leaks).

### P3.3: Scheduler progress

- [ ] Prove under stated assumptions that runnable tasks are eventually scheduled
      and one tenant cannot starve others.
- [ ] Prove active-CPU vs idle-wait accounting is exact for billing.

### P3.4: Cost and complexity bounds

- [ ] Prove snapshot, fork and rollback are O(1) in workspace size.
- [ ] Prove hot syscall paths have bounded copies and no unbounded allocation.
- [ ] Prove shared CAS page-cache lookups do not duplicate frames across tenants.
- [ ] Pair each bound with a matched benchmark (see README benchmark gate). A
      complexity proof is not a speed claim.

### P3 closure checklist

- [ ] No-panic proofs for every tenant-facing parser and syscall.
- [ ] Leak-freedom and quota-boundedness proved.
- [ ] Complexity bounds proved and backed by matched benchmarks.
