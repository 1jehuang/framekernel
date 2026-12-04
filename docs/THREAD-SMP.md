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

The Split above is the end state. The landings get there incrementally,
and each one stays green on its own:

1. Done. `runq::pin_ap` / `ap_only` (8847378): satellite keys never run on CPU 0
   (see the AP-only constraint above).
2. Done. Process docks (`linux_abi/dock.rs`, 832aa39): `cur_proc()` locks the
   dock the CPU is attached to. Its default is the CPU's own dock, which is
   identical to the old `CURRENT_PROCS`. A shared-dock pool and `attach`
   exist but have no callers yet.
3. Thread leases (next). A sibling `SavedThread` in `runnable` can be
   leased to an idle AP, which runs it in user mode on the process's
   (shared) page tables under key `(pid, tid)` with `pin_ap`. The entry
   stays in `runnable`, marked leased, so signal posting, `cgroup.threads`,
   tgkill and freeze still see the thread. Leased entries are skipped by
   rotation, futex and exit pops. Any kernel entry of the satellite (syscall,
   tick, fault) merges it back: the satellite writes its regs into the entry
   (a syscall is rewound to re-issue) and clears the lease. The process's
   own CPU then runs the syscall with the usual serialized semantics. This
   moves compute in parallel first, and syscalls follow in step 5.
4. Lease teardown. exit_group, execve, kill and mm teardown mark the process
   doomed, IPI the leasing CPUs, and wait until no entry is leased before
   unmapping. Freeze counts leased tids.
5. Satellite syscalls and faults in place: the satellite attaches to the
   process's shared dock (step 2) and runs `handle_syscall` / `resolve_fault`
   under its lock. This replaces merge-and-reissue for hot calls (futex,
   mmap, page faults). Measure lock contention on codegen-units=16 here.
6. Futex and mm split out of the process lock if step 5 contends (ping dove
   for the futex model).
7. BSP satellites (removes `pin_ap`).
