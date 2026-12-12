# Verification Roadmap: P0 to P3

This is the ordered list of what `Framekernel` intends to formally verify. Each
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

- [x] Prove production path resolution (`crates/kernel/src/vfs.rs`) never
      escapes the tenant root through `..`, absolute paths, repeated slashes,
      empty components or overlong names. Evidence (rev 538eeee): Kani
      `vfs::kani_proofs::prove_normalize_path_contained` on the production
      core `normalize_bytes` behind `normalize_path` (raw <= 6 bytes over
      `/ . a NUL`, bases `/`, `/w`, `/w/a`, unwind 14; VERIFICATION
      SUCCESSFUL in 122 s on the --mem64 runner): output satisfies
      `mounts::is_normalized_bytes`, `..`-free relative paths stay
      `is_under_bytes` their base. Host test
      `normalize_path_contained_exhaustive` checks every path to 7 bytes
      (also idempotence, base independence of absolute paths);
      `normalize_path_linux_errnos`: empty ENOENT, component > NAME_MAX and
      path >= PATH_MAX ENAMETOOLONG (Linux-exact, checked against Linux).
- [x] Prove symlink resolution stays contained, including absolute targets,
      chains, loops (`ELOOP`) and dangling links. Landed with real
      `S_IFLNK` inodes in b454699 (`symlinkat`, `readlinkat`, `lstat`,
      `O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`; snapshot-native via
      `SymlinkCreated` deltas). Kani `vfs::kani_proofs::prove_wired_walk_contained`
      (the production `walk_node` over real `OverlayEntry`s) and
      `pathwalk::prove_walk_contained` VERIFIED at 717305e (mem64, unwind 14:
      raw <= 3 bytes over `/ . a`, cwd `/` or `/a`, targets `/`, `..`, `/..`,
      `a`, <= 2 expansions). QEMU `hostile_symlinks_accept` in
      `syscall_accept` (absolute targets, `../` chains, ELOOP loops,
      dangling links, concurrent mid-walk swap: 3000/3000 swap hits);
      run-qemu, rustc, LTP (stat01/readlink01 now pass) and xboot green.
      Cost: no benchmarked workload creates a link, so all stay on the
      lexical fast path. In-guest rdtsc per resolve, base 3a12e1c vs
      b454699 over every qbench workload: delta x calls <= 0.05% of
      workload cycles (cargo build +0.026%, cargo test +0.007%, rustc
      +0.033%), below the A/A layout-noise floor (3a12e1c vs padded
      602866c, n=24/40: p50 within +/-2.5%). No measurable cost (bound 0.05%).
- [x] Cover `*at` syscalls with `dirfd`, including `AT_FDCWD` and fds opened
      before a root change. `dirfd` and `AT_FDCWD` bases are covered by the
      Kani harness (any canonical base) and the QEMU test below. pivot_root
      remaps open fds and cwd with `mounts::pivot_remap` (c024c8f), whose
      output is a normalized absolute path (unit test), so the Kani harness
      covers it; mount_accept checks openat/faccessat from pre-pivot dirfds,
      including `..` chains stopping at the new root. Gates green at c024c8f.
- [x] Hostile-path regression tests in QEMU: `hostile_paths_accept` in
      `crates/usertest/syscall_accept.c` (`..` above root, `//`, `/./`,
      `openat`/`mkdirat` with dirfd escaping via `..`, absolute path
      ignoring dirfd, ENOTDIR/EBADF dirfds, ENOENT/ENAMETOOLONG). Passes in
      run-qemu-rustc.sh at 538eeee and on Linux under bwrap.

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

- The old `prove_quota_accounting_no_overflow_or_bypass` harness no longer
      exists (removed with the copied-arithmetic harnesses on 2026-12-01).
- Done (partial): `crates/kernel/src/quota.rs` is the production charging
      primitive. Kani (`scripts/kani-harness.sh kernel ...`, all pass):
      `prove_counter_bounded_and_conserving` (a charge succeeds only within
      `max`, never overflows, uncharge never goes negative, charge+uncharge
      restores exactly), `prove_txn_rolls_back_or_releases_exactly` (a
      multi-resource charge that fails or is dropped partway leaves every
      counter as it was; a committed one is released exactly), and
      `prove_reset_releases_all` (teardown).
- Done: cgroup `pids.max` per session (`linux_abi::tasks`): fork, vfork and
      snapshot thaw (whole tree incl. frozen zombies) charge before creating
      anything and refund on every failure path (`ENOMEM`, `EFAULT`); a task
      stays charged until reaped; session teardown resets. Tenant writes to
      `/sys/fs/cgroup/pids.max` are clamped to the control-plane ceiling
      `PIDS_MAX` (4096). QEMU: `memcg_accept` checks 30-40 (EAGAIN at the
      limit, zombie still charged, reaping returns `pids.current` to base).
- Memory: `hal::mm::FrameAllocator::alloc_charged` + Kani
      `charge_accounting_matches_model` (`memory.max`).
- Done (whole path, all callers): `pids` conservation over production
      call sites. Verus `crates/kernel/verus/pids_flow.rs`
      `lemma_history_conserves`: for any history of one process (clones,
      thread exits, execs, exit/kill, reap) with the production release
      amounts `pids_flow::{extra, thread_exit, REAP}`, the ledger never
      underflows, a live process holds `max(len, 1)` charges, a zombie 1, and
      after the reap releases == charges (4 mutants). `scripts/verify-pids-flow.py`
      (11 mutants, in the Verus gate and light gates) pins every release
      site to those amounts, every thread-table insert to a preceding
      `charge_thread_id`, the single table removal to the guarded thread-exit
      branch, and thaw's charge to `held` per process. Bug fixed: a stackless
      `clone(CLONE_THREAD)` (handled in `ProcessContext::sys_clone`) added an
      uncharged thread-table entry that `extra_threads` later released, so a
      tenant could release other tasks' charges and exceed `pids.max`
      (host test `stackless_clone_thread_charges_pids`, fails before the fix).
- Open: the lemma is per process; the session sum is the sum of per-process
      histories plus thaw (assumed, not mechanized); the lint is structural
      (regex), and it assumes every runnable thread has a table entry. FDs
      are bounded per process (`MAX_FDS`, `EMFILE`) but not charged to a
      tenant counter.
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
      Kani-proved (no panic, bounded/contained): ELF `parse_ehdr`,
      `read_load_phdr`; `syscall_policy::classify` (every nr); tar
      `parse_octal`, `ustar_field`, `component` (join step); `.rk-index`
      `entry_hdr` (per-entry step: `off < next <= round8(len)`) and
      `index_path_ok`. Fuzz-only (composition exceeds CBMC's 64 GiB):
      `lazyfs::parse_entries` loop, `index_member_size`, tar `join_path` /
      `archive_path` / `mount_tar`, snapshot image decode, syscall dispatch.
      Network parsers are smoltcp's (only our glue is fuzzed).
      Signal dispositions: `signal::SigTable` replaces the `Box<[SigAction]>`
      indexed by `sig - 1` (13 dispatcher index sites gone); every lookup is
      through `sig_slot`, Kani `prove_sig_slot_total_and_exact` (total for
      every `u64`, exact `sig - 1` on `1..=64`, mutant killed). Lint
      allowlist ratcheted 340 -> 327 sites. Dispatcher-wide no-panic still
      open (FORM-CODEV G18).
- [x] Keep fuzz targets running alongside proofs. Fuzzing is evidence, not
      proof. cargo-fuzz targets `elf`, `tar`, `snapshot_image`, `rk_index`,
      `dispatch` (`scripts/fuzz.sh`; `scripts/fuzz-dispatch-long.sh` seeds
      dispatch from strace'd git/rustc/cargo and reports llvm-cov coverage)
      plus the deterministic `crates/kernel/src/fuzz_tests.rs`. Findings
      fixed with regression tests: forged `.rk-index` count reserving GBs,
      `ftruncate` growth bypassing the disk quota (OOM), ELF `phoff`
      overflow, `madvise` O(len) hang over huge unmapped ranges, and
      `ftruncate(-1)` / read-only fd returning ENOSPC instead of EINVAL
      (LTP `ftruncate_quota`).

### P3.2: Bounded resource use and cleanup

- [ ] Prove every tenant-triggerable allocation is bounded by a quota.
      Status: processes/zombies (`pids.max`), frames (`memory.max`), disk delta
      (`CowVfs` quota) and fds (`MAX_FDS` per process, so `pids.max * MAX_FDS`
      per tenant) are bounded. Gap: threads, pipes/sockets buffers, VFS
      metadata objects.
- [ ] Prove process exit and tenant teardown release every frame, fd and kernel
      object (no leaks).

### P3.3: Scheduler progress

- [ ] Prove under stated assumptions that runnable tasks are eventually scheduled
      and one tenant cannot starve others.
- [ ] Prove active-CPU vs idle-wait accounting is exact for billing.

### P3.4: Cost and complexity bounds

- [ ] Prove snapshot, fork and rollback are O(1) in workspace size.
- [ ] Prove hot syscall paths have bounded copies and no unbounded allocation.
- Shootdown IPI count (H10): Kani `prove_ipi_count_exact_per_send_scan_under_races`
      and `prove_ipi_total_bounded_over_rounds_under_races` on production
      `tlb_ack::{shootdown, shootdown_rounds}` with targets re-read
      arbitrarily between scans: exactly one IPI per remote CPU the send scan
      saw as a target, none before `publish`, total <= `(retries+1)(n-1)`,
      tight (n <= 4 / 3 CPUs). `scripts/kani-ipi-count-mutants.sh`: 6
      mutants killed. Exact count of hardware cache holders stays impossible
      (`TlbTargets.exact_impossible`).
- [ ] Prove shared CAS page-cache lookups do not duplicate frames across tenants.
- [ ] Pair each bound with a matched benchmark (see README benchmark gate). A
      complexity proof is not a speed claim.

### P3 closure checklist

- [ ] No-panic proofs for every tenant-facing parser and syscall.
- [ ] Leak-freedom and quota-boundedness proved.
- [ ] Complexity bounds proved and backed by matched benchmarks.
