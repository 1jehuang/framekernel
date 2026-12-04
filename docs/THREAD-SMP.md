# Design note: SMP thread parallelism (splitting ProcessContext)

Status: proposal (fish). Implementation starts after dove's wake-kick lands;
`linux_abi/tasks.rs` and `runq.rs` co-owned with dove.

## Problem

`CLONE_VM` threads never run concurrently. All threads of a process live in
one `ProcessContext`: the running thread's registers are live, the others are
`SavedThread`s in `proc.runnable` / `proc.futex_parked`, switched in user
space by `SwitchThread`. The run queue holds `(pid, 0)` and `ap_dispatch`
moves the whole `ProcessContext` to one CPU. rustc codegen units, LLVM,
`wild`/`mold`, and the `cargo test` harness are therefore serialized: an M6
blocker for justrust-cloud. It also means cgroup.threads cannot see the
threads of a process running on another CPU.

## Split

`Process` (shared, `Arc<SpinLock<ProcShared>>`):
- pid, vpid, `task` (TaskMeta: ns, parent), cwd, exe, `vfs`, `rng`
- `mm` (already `MmArc`, own lock)
- fds, fd_cloexec, rlimits, caps
- sigact, process-directed `sig_pending`/`sig_qinfo`, `real_timer`
- `threads: ThreadTable` (tid -> state), last_child_status, exit state
- futex wait queues (keyed by address, holds tids, not saved contexts)

`Thread` (per run-queue task, owned by the CPU running it, no lock):
- tid, regs (`UserRegs`), clear_child_tid, flags
- sig_blocked, thread-directed sig_pending, `sigsuspend_saved`, altstack
- wait_deadline, `wbuf` (moves to shared only if fd-shared writes require it)
- `Arc<Process>`

Run queue entries become `(pid, tid)`. `ap_dispatch` moves one `Thread`;
two threads of one process may be current on two CPUs at once. Core
scheduling stays per tenant (all threads are the same tenant), so the SMT
invariant is unchanged.

## Lock order (outermost first)

1. `SCHED` (run queue, parked, running, zombies)
2. `Process` lock (`ProcShared`)
3. `mm` (page tables, VMAs)
4. frame allocator / TLB shootdown (HAL)

Rules: never take `SCHED` while holding a `Process` lock (wakeups collect
tids, drop the process lock, then enqueue). Syscall hot paths
(read/write/stat/openat) take only the process lock for the fd lookup and
release it before I/O (fd entries are `Arc`). Page faults take only `mm`.

## Accounting

`RunQueue::put_current/charge` already charge per `(pid, tid)` key through
the Verus-proved `cpu_acct::charge_step`; conservation is per CPU, so it
holds unchanged with concurrent threads. Process CPU = sum over its threads.
`cgroup_members` reads `ProcShared.threads` for every process, fixing the
main-thread-only listing for processes running elsewhere.

## Tests and measurement

- QEMU (SMP4): 2-thread busy loop, assert wall < 0.75 x process CPU (in
  `cgroup_golden.c`; today wall ~= CPU).
- `rustc -C codegen-units=16` build under `run-qemu-rustc-smp4.sh`: record
  wall before/after.
- Kani/Verus: lock-order is enforced by types (a `SchedGuard` token required
  to wake), plus existing conservation proof.

## Temporary constraint: satellites are AP-only

`RunQueue::pin_ap` keeps satellite threads off CPU 0. Reason: the BSP has
no idle dispatch loop. It always runs inside the session root's
`enter_user_mode` chain, and its picks resume `(pid, 0)` process tasks
through `SwitchTask`. APs dispatch from `ap_dispatch`, which is where
satellite entry (thread regs, shared mm root, dock attach on syscall) is
built first. Cost: on an N-core host a process gets at most N-1 parallel
threads, which matters on `.metal` codegen.

Removal condition: drop `pin_ap` once a BSP pick can resume a satellite,
meaning `SwitchTask` (or a new `SwitchSatellite` action) carries the
satellite image and the BSP's park path re-enters the root caller only for
`bsp_only` keys. Acceptance: the 2-thread gate passes with `-smp 2`, where
only one AP exists, and shows wall close to CPU/2.

## Steps

1. Move shared fields behind `Arc<SpinLock<ProcShared>>` with one thread per
   process (no behavior change), QEMU green.
2. Futex/wait queues hold tids; wakeups enqueue `(pid, tid)`.
3. Allow multiple tids of one pid in `running`; remove `SwitchThread`.
4. Signals: process-directed delivery picks any thread not blocking it.
5. exit_group: mark doomed, IPI CPUs running sibling threads.
