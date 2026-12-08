# Serverless execution verification TODO

Scope: untrusted Jcode execution on shared AWS Nitro bare metal. These are end-to-end closure items, not a count of missing lemmas. Existing partial evidence does not close a row. P0 underpins P1; both underpin P2. Set numeric service objectives and an explicit adversary model before signing off performance or security.

## P0: memory, privilege and devices

- [ ] **Boot and HAL trust boundary:** Trace UEFI handoff, firmware memory map, ACPI/AP initialization, reserved regions and every safe HAL capability to its unsafe implementation. State hardware, firmware, compiler and assembly assumptions.
- [ ] **Frame lifetime and zeroing:** Prove exclusive ownership or counted sharing, zero before exposure, no double allocation/free and no reuse until all CPU and device references retire.
- [ ] **Page tables and TLB coherence:** Prove map/protect/unmap, huge pages, alias permissions, W^X, KPTI, pinned CR3 publication, PCID reuse and acknowledged remote invalidation before reclamation.
  - `tlb_ack::next_generation` proves a published successor is strictly fresh for every u64 input. At exhaustion, production `shootdown` refuses remote completion even on retry. The focused `tlb_ack.rs` Verus gate passed 10 checks and rejected four mutants. Both hosted `loom_tlb` tests passed, including a stale maximum-generation ACK. This does not establish target selection, actual hardware invalidation, or device retirement.
  - Replay `scripts/kani-harness.sh hal prove_root_scope_overflow_skip_is_sound`: four occupied root slots, a fifth root cached but not recorded, then one switch, up to two full-flush interrupts, and an initiator invalidation. Kani: 0/460 failures, 9 unreachable checks, both overflow-retained and overflow-cleared covers reached. The initiator scan is atomic in this model. Torn scans, raw CR3 loads, and actual IPI completion are not discharged by this harness.
  - Fifth-root publication: `justrust test -p modelcheck --release --test shuttle_tlb fifth_root` passed both cases. With four occupied slots and no prune, the six orders of publication/fill versus PTE clear/scan cover all distinct sequentially consistent outcomes: slots never change and the scan ignores `last`. Loading before publication admits a stale translation and the negative control detects it. This does not cover concurrent prune, raw CR3 assembly, or hardware page-walk ordering.
  - `scripts/kani-harness.sh hal prove_prune_cannot_hide_advertised_kept_root_from_torn_scan`: production `rootset::prune` writes versus production `holds` loads. Starting from arbitrary slots and overflow, a previously advertised nonkernel current or last root cannot disappear from a scan spanning any single prune. Each load sees any nondecreasing prefix of writes. Kani: 0/408 failed, 8 unreachable, both covers reached. Assumes a single writer and sequential consistency; does not prove which roots a CPU can cache, multiple prunes or hardware invalidation.
- [ ] **Usercopy and recoverable faults:** Prove canonical whole-span permissions remain valid or fault safely during concurrent remap. Cover partial copies, precise exception dispatch, SMAP restoration and errno. c5b40e0 covers only the linked EFAULT continuation.
- [ ] **Privilege and CPU-local transitions:** Check linked syscall, trap, interrupt, return, context and XSAVE paths for stack, GS, flags, registers and per-CPU state isolation on every exit.
- [ ] **DMA isolation and revocation:** Prove per-device IOMMU domains, descriptor and MMIO bounds, DMA pin lifetime, invalidation acknowledgement, queue draining and reset before reuse for NVMe and ENA.

## P1: tenant authority and resource limits

- [ ] **VFS and namespace containment:** Compose pathwalk with dirfds, symlink races, mount/pivot/unmount/propagation, bind flags and user namespace mappings. No escape or host privilege.
  - Replay at `8bdc67d`: `scripts/verify-verus.sh --roots crates/kernel/verus/pathwalk.rs crates/kernel/verus/mount_path.rs` passed both roots (39 and 58 checks, with overlapping pathwalk code) and all selected mutations. Lookup and the public forwarding wrapper have external bodies. A normalized path is not proof that a concurrent namespace lookup returns an authorized inode.
- [ ] **Process and object authority:** Prove PID/session generation, procfs, signals, wait, FD reuse, dup, fork/exec/CLOEXEC, IPC, sockets and futex keys preserve authority.
- [ ] **Secrets and network boundaries:** Keep credentials out of memory, mounts, snapshots and logs. Authenticate runtime operations and enforce egress policy including IMDS, host services and other tenants.
- [ ] **Every-path quota conservation:** Charge memory, tasks including threads/zombies, FDs, buffers, disk deltas and metadata before publication. Bound CPU and network use. Prove exact rollback/refund under errors, races and limit changes. 48ce856 covers sequential object-ledger isolation. 0d288dd checks two concurrent reservations at six fixed-limit boundaries, not concurrent limit changes.
  - `9e88003`: all three retained-allocation token tests passed on the hosted runner. A construction failure refunds its own reservation, preserves prior charges, and makes capacity reusable. Still open: attach these tokens at private VFS allocation sites and check that rollback and final release refund the originating tenant exactly once.
- [ ] **Complete tenant destruction:** Prove cancellation, exit, reap, OOM, crash cleanup and destroy revoke handles and reclaim every resource exactly once without affecting a peer.

## P2: concurrency, snapshots and durability

- [ ] **SMP lifetimes and ordering:** Under an explicit x86/atomic and interrupt model prove locks, lock order, IRQ/preemption and reference lifetimes serialize shared accesses without deadlock or use-after-free.
- [ ] **Core scheduling and switch barriers:** No cross-tenant SMT siblings, including migration, interrupts and idle transitions. Verify IBPB/VERW where required; state residual shared-hardware channels.
- [ ] **Wakeups and scheduler progress:** Prove no lost or cross-tenant wakeups across futex/CoW/unmap, pipe and worker waits. Bound starvation and cancellation under stated fairness and load assumptions.
  - Replay at `44e51a4`: `scripts/verify-verus.sh --roots crates/kernel/verus/wake_ring.rs` passed 16 checks and eight mutation controls. The blocked-task invariant assumes locked readiness checks, publication of the key before unlocking, and a sequence mirror that never runs ahead. Eventual service additionally requires pending wakes to drain. This is not a starvation bound or an execution of the hosted poll/idle models.
  - Hosted modelcheck replay: `kernel_poll_keyed` passed 4/4, with exhaustive single-writer cases inside the model and 20,000 sampled two-writer schedules. `kernel_idle_kick` passed 3/3, sampling 3,000 schedules with two idle CPUs and two wakes. Four deliberately broken variants were detected. Modeled interrupt delivery is not hardware evidence or a latency bound.
- [ ] **Consistent freeze and restore:** Specify a freeze linearization point. Quiesce CPUs and DMA; preserve task tree, IPC, FDs, mappings, dirty pages, file offsets and timers or reject unsupported state atomically.
  - `76e1691`: live thaw now defers publishing frozen zombies until fallible preparation succeeds. The late-failure regression checks no published tasks, PID refund, address-space cleanup and successful retry. This is not proof of atomicity for every restore resource.
- [ ] **CoW and CAS isolation:** Prove parent/sibling and immutable CAS bytes cannot be changed through aliases, shared mappings or dirty writeback. Preserve intended intra-tenant sharing and CAS ACLs.
- [ ] **Snapshot identity and randomness:** Bind restore/fork to an authorized tenant and fresh generation. Prove fresh entropy and mandatory reseed before any user return or RNG output. c89568c covers resolver PID/epoch; b88f063 is conditional on distinct entropy.
- [ ] **Thaw clocks and CPU billing:** Clocks stay monotonic across hosts. CPU accounting counts execution exactly once across migration, concurrent threads, waits and freeze, excluding suspended time.
- [ ] **Durable commit and recovery:** Prove atomic snapshot publication, content integrity and authorized manifest lookup. After interrupted writes, retries, host loss or upgrades, recover the last acknowledged workspace or report explicit failure without partial restore.

## P3: ABI, availability and cost

- [ ] **Linux ABI and worker semantics:** For the supported syscall surface prove Linux-visible layouts, results, errno, signal and process semantics for exec, threads, pipes, epoll, filesystem and network workflows. Specify call/result/cancel races and process-group cleanup.
  - Fixture `dc11df3`: `link_hard` passed on reference Linux and in the local Framekernel QEMU guest. `RENAME_NOREPLACE` returned `EEXIST` for two names of one inode; ordinary rename preserved both names, the inode and its link count. The guest run of `scripts/run-qemu-ltp.sh` reported 96 passes, no skips or expected failures in the summary, and QEMU exit 33. This is workload evidence from that working tree, not a proof of the full ABI or a run on Nitro.
- [ ] **Malformed input and bounded work:** Cover dispatch, ELF, tar, rootfs/index, snapshot decode, network and control messages. Every path terminates within stated limits, returns errno/signal or rejects input without host panic, overflow or unbounded allocation.
- [ ] **Snapshot complexity:** Prove workspace root capture/fork/rollback O(1) in workspace bytes and entries. Separately bound RAM fork by mappings, dirty serialization by changed bytes and deferred work by its actual payer. Do not label page-table traversal O(1).
- [ ] **Hot-path implementation cost:** Connect actual Linux syscalls and HAL implementations to bounds for copies, allocations, page-table accesses, flushes and H10 remote IPIs. Include failure and fallback paths.
- [ ] **Cache sharing and idle costs:** Prove one resident frame per authorized immutable CAS page under concurrent misses, correct eviction/pins and no private write leakage. Bound idle RAM, idle BSP work and cross-tenant interference for explicitly counted resources.

## Acceptance: evidence, not theorems

- [ ] **Replayable proof evidence:** For every claim record production symbol, commit/artifact, toolchain, bounds, assumptions, negative control and reproducible CI command. Gate changes to trusted code.
- [ ] **Hostile multi-tenant and ABI tests:** Run adversarial SMP QEMU, differential Linux/LTP, fuzz and isolation-under-abuse suites. Cover racing mappings, cancellation, stale handles, quota exhaustion and peer progress.
- [ ] **Real worker lifecycle acceptance:** Run all six tools, parallel calls and cancel, shell/git/python/node, stdio MCPs, long jobs and networking. Verify API lifecycle, off-host logs/metrics and byte-identical cross-boot and cross-host recovery.
- [ ] **Nitro hardware and benchmarks:** Run disposable TTL .metal with verified termination. Verify real IOMMU, SMP, NIC and storage. Predeclare thresholds; compare matched cold boot, freeze/thaw, p50/p99 tool latency, idle footprint, contention, real Jcode and Cargo against Linux/microVM baselines.
- [ ] **Release and incident gates:** Stage operator-only, allowlisted and untrusted rollout separately. Require independent security review, findings fixed, kill switch, drain/update rehearsal and tested microVM fallback without loss of committed state.

Detailed ledgers: `P0-VERIFICATION.md`, `VERIFICATION-ROADMAP.md`, `COST_COMPLETENESS.md`, `PROOF-COVERAGE.md` and `JCODE-SANDBOX-READINESS.md`.

### Cross-boot workspace and clock evidence

At `0867164`, 316 kernel host tests passed. In the same-key second boot of `scripts/run-qemu-xboot.sh`, the restored guest read the frozen contents of closed tracked and untracked files, while the importer kept its own workspace. The clock assertion failed: the guest observed monotonic time advancing from 3.942 s to 20.256 s against a 2 s allowance. That run did not reach the remaining boots. This is partial workspace evidence, not a cross-boot acceptance pass or a production latency measurement.

Follow-up at `c3b4af3`: `QEMU_STALL_SECS=45 scripts/run-qemu-xboot.sh` passed all four boots with a 906236-byte sealed image. The guest sampled immediately before freeze and after resume, checking both libc and the direct syscall against the original two-second allowance. Local thaw and same-key reboot restore passed. Different-key import and runtime-visible firmware key import were rejected. No kernel clock change was needed. This checks this guest and key configuration, not cross-host authority, CPU billing, or a latency percentile. This runner opts out of the IOMMU requirement and is not DMA isolation evidence.

### Worker wakeup and child cancellation evidence

`007dfa1` delivered SIGCHLD to a parent running on another CPU. On two fresh two-vCPU QEMU boots, the same prebuilt worker completed the shell pipeline and returned the correct file contents for two outstanding read IDs. For fatal child cancellation, the guest also blocks SIGCHLD, opens a signalfd, kills its child, waits for readable notification, then verifies the child's PID and SIGKILL termination with waitpid. The `007dfa1` EFI timed out at the signalfd poll; the revised EFI passed that assertion and the worker smoke on the identical guest disk. These are process-level tests, not a proof of remote API cancellation or whole-tenant teardown.

### CPU accounting and scheduler fairness

`7f1aa57` proves with Kani on production `charge_step` and with Lean that an intermediate sample cannot change a continuously running interval's charge, including saturation. `fa51cf4` separates the billing cursor from the dispatch timestamp: the original queue missed its preemption deadline after a sample one nanosecond before expiry. Both dispatch paths passed the corrected regression. Neither result proves that all scheduler events are counted on all CPUs.

### Quota races and snapshot decode bounds

`052d523` fixes a race in object admission: a reservation could observe an old limit and later refunded usage even though it never fit at any instant. Six hosted Loom tests passed after serialization. The production Kani harnesses `prove_obj_ledger_conserves` and `prove_object_tokens_refund_only_their_origin` also passed on the revised implementation. These are complementary checks, not a proof of every quota site.

`dfdd3a5` checks input length before reserving the snapshot process table. `0502161` proves the production preflight agrees with the mathematical `count × 40 ≤ remaining` for all x86_64 counts and lengths. Eleven snapshot-image tests passed; the preflight theorem alone does not bound total decoder work or allocation.

### Further evidence for open release gates

| Gate | Status | Verified increment | What remains open |
| --- | --- | --- | --- |
| Rollback cost | Cost grows with dirty delta | `19a054a`: rollback made one 64-byte allocation in each tested fixture. Synchronous frees rose from 1 with zero dirty paths to 2,216 with 256; counts matched on 8-file and 4,096-file bases. | End-to-end rollback is **not constant work in the dirty delta**. Bound foreground reclamation separately and measure latency on hardware. |
| Descriptor allocation cost | Search cost proved | `9b3aee4`: for any table length, finding a free descriptor at index `fd` examines exactly `fd - hint + 1` slots. On a miss it examines only the remaining suffix, or zero slots if the hint is at or beyond the end. Verus rejected a duplicate-inspection change. | Maintenance of the hint across every caller and total syscall latency. A long occupied suffix is not constant-time. |
| Failed thaw | Selected failures tested | `8eb9662`: failure to clone shared memory leaves no new namespace references. Successful thaw acquires one reference per live process. The snapshot suite passed 44 tests. | Other error paths and reclamation under concurrent teardown. `920ffb6` separately verifies thaw namespace ID exhaustion: the last ID is issued once, then allocation fails until session reset. |
| Worker lifecycle | QEMU fixture passed | `730720f` exposed a live descendant after explicit cancellation. With the process-group and reaping fix (`fc65238`), the unchanged strict QEMU fixture passed on the candidate worker and failed on the original worker. An overlapping hook on the same worker completed after both cancelled PIDs disappeared (`80b2799`). All 321 hosted kernel tests passed. | See timeout and Linux overlap evidence below. Whole-tenant destruction and service API cancellation remain open. |
| Billing and progress | Single-queue evidence | `dab390e`: production Kani harness `billing_reads_preserve_slice_and_high_water_charge` covers two arbitrary readings, including clock regression and saturation. All 16 run-queue tests passed. | Cross-CPU migration, event coverage, and wall-clock starvation bounds. |
| Rootfs reads | Arithmetic proved | `64ae117`: `prove_rk_index_padded_extent` checks padded-read arithmetic for all `u64` base LBAs, relative LBAs and sizes. Six lazyfs tests passed. | Overflow safety alone does not confine reads to the authorized partition. |
| Quota performance | Host benchmark only | `41b9761`: `scripts/bench/quota-contention.md` records distributions for shared and independent ledgers. At four workers the medians were 299.00 and 4.94 wall-clock ns per completed pair, respectively. | This compares ledger sharing on one Linux host, not before/after cost or a Nitro performance objective. |

`5bd2c2e` separately tests a timed-out hook while another hook runs on the same worker. On Linux and two-vCPU QEMU, timeout returned 124, both the shell and its child disappeared, and the peer completed. Explicit cancellation is distinct: a Linux overlap run left a zombie shell while the peer was active, despite the guest passing. That Linux reaping regression was subsequently fixed in Jcode. The unchanged Linux fixture failed twice before the fix and passed three times afterward. In the final two-vCPU QEMU replay, both explicit cancellation and timeout removed the target shell and child before the overlapping peer was released; the peer then completed without a late response. This used a host-built worker, not an in-guest build. The serial log was retained in the local guest acceptance artifacts. Service API cancellation and whole-tenant teardown remain open.

`5f0f6c6` adds a separate boot scan-window guard for lazy metadata, padded file reads and eager fallback. Replay the arithmetic proof with `justrust verify -p kernel --lib --harness prove_tar_window_contains` and the integration unit tests with `justrust test -p kernel --lib lazyfs::tests`. Seven unit tests and a QEMU lazy-rootfs boot passed. The configured window is not authenticated partition metadata.

Replay the checklist's commit-reference checks with `python3 scripts/verify-serverless-evidence.py` and `python3 scripts/test-serverless-evidence.py` (`8408920`). Reachability makes a reference auditable; it does not validate the claim attached to it.

Worker artifact replay: `7cea8d9` records the host-built candidate and guest evidence. Run `python3 scripts/check-worker-artifacts.py` to check the five local artifacts. A missing artifact is not a passing replay. This does not certify a guest build or Nitro execution.

`RustBilling.billedSamples_exact` proves that during one uninterrupted dispatch any finite sequence of repeated, backward or forward u64 timestamps charges only the high-water advance, capped at u64::MAX. Replay: `cd proofs/lean && lake env lean RkProofs/RustBilling.lean`. This models `runq::Running::sample`, not dispatch, migration, or the source-to-model correspondence.

At `1735c01`, linked usercopy checks cover the successful return path and restart-equivalence of the copy loop under stable mappings and an intact call frame. See `docs/traces/usercopy-success-return.md` and `docs/traces/usercopy-restart-receipt.md`. Neither claim establishes fault delivery or safety across a concurrent remap.

Quota receipts: `f9cf8ab` checks final-reference refund and independently restored objects. `0d24ef0` checks two outstanding receipts on one tenant after limits are lowered. Neither establishes that every private allocation site charges the correct tenant. Bounds and replay commands: `docs/QUOTA-SHARED-REFUND-PROOF.md` and `docs/QUOTA-RECEIPT-PROOF.md`.

Strict prebuilt worker replay: the former manifest replay command omitted `JCODE_SMOKE_DESCENDANTS=1` and a fresh guest passed the ordinary smoke without running the peer fixture. The corrected command in `docs/evidence/jcode-worker-70b38ad08.json` passed on a second fresh guest. The runner now requires both peer-completion markers (explicit cancellation and timeout) and the final peer fixture verdict in strict prebuilt mode. This used a host-built worker, local QEMU, and the current working tree, not an attested clean image, production runtime API, or Nitro isolation test.
