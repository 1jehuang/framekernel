# TLA+ models

Three TLC-checked models of the concurrency and snapshot protocols in the
kernel. Each is written against the code at `8924376`. Each action names the
function it abstracts, and the tables below list them.

Run them on the cloud runner, never on a laptop:

```sh
scripts/cloud-qemu.sh --mem64 --dirty scripts/verify-tla.sh
```

`scripts/verify-tla.sh` fetches a Temurin JRE 17 and `tla2tools.jar` v1.8.0
into the cache. It checks every `docs/tla/cfg/*.cfg` against the module
named by the config prefix (`tlb_` → TlbShootdown, `snap_` → SnapshotFork,
`xfer_` → ExportImport) and writes `summary.txt` plus a log per config. A
config whose first line says `EXPECT VIOLATION` is a mutation or
known-bug check. It passes (`VIOL-OK`) only if TLC finds a counterexample.
Every other config must finish with no violation.

## TlbShootdown.tla

This model covers the rootset, PCID NOFLUSH switching, KPTI pairs, CoW
downgrade, CoW break and teardown shootdowns.

| Action | Code |
|---|---|
| `Fill` | hardware TLB fill from the live PTE of `cr3[c]` |
| `Enter` / `Exit` | `syscall.rs` entry/exit through `kpti_enter`/`kpti_exit` (gs:[48]/[56]) |
| `Idle` | AP idle loop `sti; hlt` |
| `SwBegin`/`SwSlot`/`SwLoad`/`SwPub` | `paging::switch_pml4` (2032): PCID slot pick, `write_cr3` (231), `tlb::note_cr3` (86), `publish_cr3_pair` (1173) |
| `RawLoad` (BYPASS only) | raw `mov cr3` in syscall.rs entry/exit with no `note_cr3` |
| `ForkDowngrade` | `clone_tree` (2811) + `cow_mark` → `cow_downgrade_flush` (1676, `flush_all_cpus_scoped(true)`), fork fails on `false` (3050) |
| `CowUpgrade` / `CowBreak` | `cow_fault` (1583/1889), `cow_break_commit` (1663) |
| `Teardown` | `destroy_user_pml4` (715/1875) → `flush_root_cpus` (tlb 463) |
| `Lock` | `acquire_step` + shootdown publish/IPI, `is_target` (320) |
| `Complete` | `all_acked` re-evaluating `is_target` |
| `GiveUp` (TIMEOUT only) | shootdown timeout: fork fails, break leaks old frame (`COW_LEAKED_FRAMES`), teardown leaks the root |
| `Respond` | `handle_ipi` / initiator answer: flush, `prune_roots` (121), ack |

Abstractions: one VA per root, so each root has one PTE `{w, f}`. TLB
entries are `{root, frame, w}`. The global kernel root is `K`. Frames carry
refcounts.

Invariants:
- `TypeOK`
- `NoStaleWritable`: no CPU has a writable cached translation unless it
  matches the live sole-owner PTE, the root was leaked, or a shootdown that
  covers it is in flight.
- `NoUseAfterFree`
- `RootsetSound`: the Kani `prove_root_scope_skip_is_sound` premise.

| Config | Meaning | Result |
|---|---|---|
| `tlb_scope_off` | production `ROOT_SCOPE=false`, acks always arrive | see summary |
| `tlb_scope_on` | root-scoped flushes, every CR3 write via `note_cr3` | see summary |
| `tlb_bypass` | EXPECT VIOLATION: raw `mov cr3` skips `note_cr3`, so the rootset misses a root that `ROOT_SCOPE` skips | VIOL-OK (12 steps) |
| `tlb_timeout` | EXPECT VIOLATION: a timed-out shootdown leaves a stale writable entry, and a later CoW break copies the frame, so writes are lost | VIOL-OK (22 steps) |

The `tlb_timeout` trace:
1. c1 is mid-`switch_pml4` with IRQs off and holds a writable entry for f1.
2. c2 forks and downgrades. c1 cannot ack, so c2 gives up and the fork fails.
3. c3 CoW-breaks rA onto f2, and its shootdown also gives up.
4. c1 can still write f1, which is now a leaked copy. The parent's writes are lost.

This happens only when acks time out. The bounded IRQ-off window should
prevent it on real hardware, but the timeout path is still unsound.

## SnapshotFork.tla

This model covers live-snapshot freeze/thaw with anonymous shm (wolf
`771c7fd`), clock lag and CSPRNG reseed. Contexts: F is the freezing caller,
P is a parked mapper, R is a mapper that may be running, `tmpl` is the
snapshot, and C1/C2 are thawed clones. O1/O2 are the clones' shm objects.

| Action | Code |
|---|---|
| `Store` | user write through a writable leaf |
| `WriteFault` | `shm_anon::fault` (89): if the page is HELD, copy it. Otherwise re-map it writable |
| `Sched(p)` | scheduler moves P/R between `s.running` and `s.parked` |
| `Tick` | monotonic clock advance |
| `Protect` | `protect_shm` (live_snapshot.rs 77): protects the caller and `s.parked` only, then SCHED is dropped |
| `Snap` | `freeze` (206): `capture` (reseed via `spawn_child_context`), `snapshot_shm` (52, HELD+1), `frozen_mono_ns` |
| `AtomicFreeze` (fix) | protect every mapper and take HELD in one step under the page lock |
| `Thaw` | `thaw` (341): `clone_space`, `capture` + `SandboxRng::reseed_on_fork` (rng.rs 30), `clock::thaw_mono_lag` (177) |

Invariants: `SnapshotImmutable`, `NoSharedWritable`, `ThawResumesExactly`
and `DistinctRng`. Temporal property: `MonoNeverBack`.

| Config | Result |
|---|---|
| `snap_code` | EXPECT VIOLATION, **real bug**. Trace: Protect → R's WriteFault re-maps the unheld page writable → Snap shares the frame → R's Store changes the snapshot. `SnapshotImmutable` breaks in 5 states |
| `snap_fixed` | `ATOMIC_FREEZE`: must hold |
| `snap_noreseed` | EXPECT VIOLATION (mutation): skipping reseed breaks `DistinctRng` |

## ExportImport.tla

This model covers cross-machine EXPORT/IMPORT of sealed snapshot images and
the rollback EBUSY rule. Machines m1..m3, tenant mapping `TenantOf`.

| Action | Code |
|---|---|
| `Write` / `MapShared` | tenant writes, shared writable file mmap |
| `Freeze` | `freeze`, EBUSY at live_snapshot.rs 231 |
| `Export` | `image_io::export` (935): rejects shm with EINVAL, seals with `seal_key` (35) |
| `Import` | `image_io::import` (1046): open with the machine's key, clock resume |
| `Rollback` | `rollback_files` (477, EBUSY 509/513) → `vfs.rollback` (vfs.rs 662/1136) |

Invariants: `NoCrossTenantImport`, `ImportIntegrity`, `ImportClockResumes`,
`NoShmExport` and `NoDivergedMapping`.

| Config | Result |
|---|---|
| `xfer_code` | EXPECT VIOLATION, **code gap**. `vfs.rollback` does not check for live writable shared mappings (shared-file-mmap.md §7 requires EBUSY), so the mapping diverges from the rolled-back file |
| `xfer_ebusy` | `ENFORCE_EBUSY`: must hold |
| `xfer_hostkey` | host RkSnapKey per tenant: must hold |
| `xfer_sharedkey` | EXPECT VIOLATION: one host key for all tenants permits cross-tenant import |

Bounds are in each cfg (MaxOps, MaxVal, MaxTime, MaxView, MaxData,
MaxSnaps, MaxNet). The latest state counts are in the run's `summary.txt`.
