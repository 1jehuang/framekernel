# Independent memory domains under OOM pressure

Run `scripts/run-qemu-memcg-peer.sh` locally (KVM, OVMF, two single-threaded cores). The opt-in fixture prints the directory containing the serial log. No cloud account is used.

**Before OOM:** CPU 0 runs a Ring 3 child faulting in anonymous pages under its 64 MiB firmware ceiling. CPU 1 explicitly selects a different charge domain and services one kernel-side frame request at each of three rising victim watermarks: 16, 32 and 48 MiB. Each request allocates, writes and releases one frame. Peer usage must go from one reserved frame to two and back to one at the unchanged 4096-frame ceiling. Each request must finish within one guest TSC second, excluding the wait for its watermark and serial printing. Each completion checks that victim usage has not fallen and its kill counter has not advanced. The host checks these records precede the actual OOM and reap records.

**After OOM:** The victim parent must reap its child with SIGKILL and reuse 32 MiB. The parent is not the independent peer. A separate Ring 3 tenant then dirties and reads back 1,024 anonymous pages in the peer domain and releases them. Its run must not change the victim domain's accounting. Only the victim kill count may advance, by exactly one.

One local QEMU run observed 4,786, 2,274 and 2,170 guest TSC cycles per frame request at 4,096, 8,192 and 12,288 victim frames respectively, before the kill. These are three samples, not a latency distribution or a production bound. This demonstrates concurrent **kernel-side frame service** in the peer charge domain, not simultaneous Ring 3 tenant scheduling, dispatch-time domain restoration or bare-metal behavior.

## Prerequisite for a pre-OOM Ring 3 peer

`linux_abi/tasks.rs::ensure_session` adopts one BSP-pinned root and records one caller-owned base PML4 in the shared `SCHED`. Root exit sets `draining`, retires other CPUs' tasks, and tears down parked survivors. A second `run_build_fixture` on an AP is therefore not an independent session. The scheduler captures the trusted launcher’s CPU charge domain when adopting that single root. Process dispatch and AP thread leases reinstall the root’s domain, including for fork, exec and thaw descendants in this session. AP dispatch restores the previous CPU-local domain on return, including idle and rejected-image paths. This does not assign a second domain to a fork or introduce a new root lifetime. The host regression `dispatch_restores_root_charge_and_rolls_back_on_return` checks the process dispatch and scope restoration with distinct, non-default domain IDs.

A safe launcher needs independently owned root lifetimes (including PML4 cleanup and exit), a trusted tenant/domain binding for each independently live root, and dispatch that installs that binding before faults or usercopies on every CPU. It must preserve the hardware Ring 3 tenant gate, not merely change the allocator slot. Pinning two processes to different CPUs does not provide these guarantees.

Acceptance for that launcher: issue a fresh challenge only after victim usage crosses a watermark; have the peer compute and return its reply from userspace. Attribute the reply at the kernel boundary to its expected root and domain. Repeat at a strictly higher victim watermark with the original kill counter unchanged, then observe the victim OOM and reap. Neither an AP kernel callback nor a reply first observed after the kill counts. The current harness does not pass this stronger criterion.

### Root teardown scope

The single BSP launcher now supplies the session identity captured at root
adoption. AP process and thread-lease dispatch install that captured Ring 3
gate identity and restore the previous raw override on scope exit. Saving
the resolved identity instead would freeze an idle CPU's session fallback.
`SessionChain.ap_scope` models intervening session advances assuming a
non-migrating scope and no competing override writer. The BSP fixture pins
its issued identity around user entry; adoption reads the effective gate,
not a later global publication. Unscoped boot paths retain session fallback.
This is not independent multi-root admission.

A `Sched` now owns one `RootLifetime`: the root PID, caller's return PML4, charge domain, drain state and PID/TID allocator. Root exit resets scheduler bookkeeping in that instance, not a global PID counter. `draining_root_preserves_peer_lifetime` exercises the production adoption, drain and reset on two host-side scheduler instances with the **same** root PID. After one drains, the other can still dispatch, retains its zombie and PID charge, and allocates the next PID without reuse. The PML4 values in this test are identifiers, not hardware page tables.

Production still has one `SCHED` and one admitted Ring 3 root. Before enabling a second, route process docks, AP leases, PID lookups, signals/futex keys and CPU accounting by trusted root identity, partition snapshot storage and namespace teardown, and limit AP retirement and address-space destruction to the departing root. Verify survivor dispatch and user memory on hardware-backed page tables during teardown in addition to the pre-OOM userspace challenge above.

Shared futex waiters and wake credits now belong to the scheduler root lifetime. Physical-word lookup, parked-thread delivery, cancellation and cleanup stay within that scheduler. `shared_futex_wake_stays_in_owning_root` exercises identical word addresses and guest IDs in two host-side schedulers. This does not enable a second production root.

Two more prerequisites have host regressions. At `e63b47c`, draining a root removes its live snapshot handles without removing the peer's handles, even with colliding numeric IDs. This is distinct from principal authentication for portable images. At `7213de9` and `37e5663`, clearing a departing scheduler's deferred signal state does not hide a pending signal in the peer scheduler after PID reuse. These tests use two scheduler instances, not two concurrently executing Ring 3 roots. The pre-OOM challenge above is still required.

### Protected two-vCPU replay

Clean revision `99de50ac` used launch domain 3 and peer domain 2 with
VT-d translation and interrupt remapping. The three kernel requests completed
at 4,097, 8,192 and 12,288 victim frames before OOM. The separate userspace
peer ran after reap. This is not simultaneous userspace service. The Lean
proof checks strict sample ordering given accepted readings, not their origin.

```sh
python3 scripts/check-memcg-pressure.py --require-launch-domains --require-weights --require-post-reap docs/evidence/memcg-peer-99de50ac/events.txt
scripts/verify-peer-pressure.sh
```

The archive includes five preboot hashes and selected serial lines. Full serial
SHA-256 before filtering: `146a36b9f406d680370bf50350510df9b362527fff45c82947e52e36bc3d4add`. The older
receipt below uses kernel domain 1 and does not meet the new launch gate.

### Archived two-vCPU pressure receipt

`docs/evidence/memcg-peer-333e83f/` contains the five preboot input hashes and
selected serial lines from the December 9 run. Replay the event-order check:

```sh
python3 scripts/check-memcg-pressure.py --require-weights docs/evidence/memcg-peer-333e83f/events.txt
```

The excerpt keeps lines matching `memcg|memory quota` case-insensitively and
removes carriage returns. Full serial SHA-256 before filtering:
`59703570dfb9b44c75bff7031ccd94cfca50532aff0cfb90d515a39438ff5485`.
This is not a new boot or a signed attestation. The pre-OOM witness is
kernel-side; the independent userspace readback occurs after reap.

### Session IDs do not imply fresh quota

`percpu::begin_session` issues a new tenant ID. `tasks::ensure_session`
passes the launch CPU's `mm::current_domain()` to `RootLifetime::adopt`;
that method records the domain without checking its frame balance.
`RootLifetime::finish_drain` resets the scheduler's `root_domain` field to
`DEFAULT_DOMAIN`, not the HAL frame ledger. A caller reusing a domain must
therefore not infer fresh quota from a new tenant ID or a completed drain.

In an instrumented two-vCPU run with explicit domain reuse, domain 1 held
48 of 16,384 frames before session 5 and 234 before successor session 6.
Session 6 and then independent session 7 (domain 2) each validated 1,024
pages. In a separate attribution run, releasing only the 186 new read-only
cache entries after mapping references reached zero returned domain 1 to
48 frames. This was test-only eviction, not automatic production cleanup.
These runs do not establish a deployment policy for assigning domain IDs.

### Running PID quota versus retained process entries

In the control-plane `ProcessTable` at `7bd1c31`, `spawn_root` and
`fork_process` compare the running count with `max_pids_per_tenant`.
`exit_process` refunds that count on the first exit. It leaves the complete
`ProcessEntry` in `procs`, including its `CowVfs` and `SandboxRng` fields;
`wait4` removes the entry. Neither insertion path checks a separate count
of retained entries. Consequently the running PID limit alone is not a
bound on retained entries. This is source inspection of the control-plane
table, not a measurement of retained bytes or a claim about Linux ABI tasks.

As of `e1fc74a`, `ProcessTable::new(n)` limits running processes to `n`
per tenant and total entries (running plus unreaped) to `n.saturating_mul(2)`.
`with_limits` sets the limits independently. Both `spawn_root` and
`fork_process` check both limits before assigning a PID. First exit refunds
only the running slot; successful `wait4` refunds the entry slot. A caller
that never reaps can exhaust its own entry budget even with no running tasks.

The QEMU control-plane selftest sets the limits to three running and two total.
One running root and one exited child fill the total budget: root creation and
fork both refuse, a peer gets PID 3, and reaping status 17 permits one fork
(PID 4) before refusal resumes. This bounds entry count, not payload bytes.
It does not provide a reaper for orphaned roots or a deployment memory-domain
handoff policy.

### Replay the control-plane checks at `741a735`

From the repository root on a local QEMU/OVMF test host, run in Bash:

```bash
set -euo pipefail
src=$(mktemp -d)
git archive 741a735 | tar -xC "$src"
cd "$src"
./scripts/run-qemu.sh 2>&1 | tee boot.log
grep -F '[rust-kernel] M32b ok: HTTP/1.1 control-plane (POST /fork over smoltcp TCP) verified' boot.log
```

Require **both verdicts from the same run**:

1. **Control-plane check:** `M32b ok` is printed only after `control_plane::selftest()` returns. The first `/fork` crosses the guest TCP stack. The subsequent `/fork` and `/exec` checks call the handler directly: each must return HTTP 429 with `{"error":"pid_quota_limit"}`, leave the owner's running count unchanged, and leave PID 2 available to the peer. First exit frees one running slot and the exited parent cannot fork (`ESRCH`). Duplicate exit preserves status 7; neither duplicate exit nor reap frees the replacement's running slot. With separate limits of three running and two retained, a peer's targeted and any-child waits both return `ECHILD`. Only the parent's reap of status 17 admits one more fork (PID 4).
2. **Whole boot:** `run-qemu.sh` must exit zero. The guest writes `0x10` to the debug-exit device, QEMU returns 33, and the wrapper maps 33 to success. A raw QEMU exit of zero is not a pass. `pipefail` keeps `tee` from hiding a failed boot. A marker followed by a later panic is not a passing boot; a missing marker is not evidence for the quota check.

`scripts/run-qemu-ltp.sh` is a separate userspace Linux ABI gate. For example, `./scripts/run-qemu-ltp.sh wait401` checks Linux `wait4`; its `LTP gate: PASS` is not the in-kernel `ProcessTable` verdict. At `741a735` first exit drops the table's workspace and RNG handles, but these checks count slots and observe status, not physical frame reclamation or refunded bytes.

### File-object lifetime controls (`094d7ff2`)

The guest held weak references to child-private and shared `FileData` objects.
It checked that the private object was live before exit and had no strong owner
before `wait4`, that the parent still read the same shared object and bytes,
and that the child remained waitable with status 17. The normal guest also
passed all 98 userspace conformance cases. Serial SHA-256:
`3291b28dd7d6a62ba6608a2269ab6b39d4ec5e6f0843b535c3408ba2bd990498`.

A separate control omitted the assignment that clears `proc.live` on exit;
its guest stopped at `private file still held before reap`. Serial SHA-256:
`7cc2c6e7bee8eec3fd4b66d4e5d752e29dd205204a8c46a247d7b5d2fe26742b`.
These are file-object observations, not measurements of backing-page charges.

**Which counter applies?** On x86-64 guest builds, `PageBuf::new_zeroed`
uses `mm::alloc_frame`, not `mm::alloc_frame_charged`; its `Drop` calls
`mm::dealloc_frame`. The allowlist in `scripts/check-frame-mints.sh` labels
this path as tmpfs/page-cache storage covered by VFS disk-delta accounting.
Consequently a tenant `memory.current` decrement is not the expected witness
for this particular file page. Distinguish last strong page ownership, return
to the physical allocator, and release of logical VFS quota. The source
allowlist alone does not establish any of those runtime events.

### Backing-page lifetime control (`ff978c9d`)

The local guest checked two distinct one-page files. After child exit, before
`wait4`, the weak reference to the child-private `PageBuf` no longer upgraded.
The parent still held the same shared page and read the original bytes. The
subsequent wait returned status 17. The full guest run passed 98/98 LTP cases;
its serial SHA-256 was
`ecb45478d7f768a2039e61f9d4d262b5052dd97ff3e21df797bffb6f8005063e`.

To distinguish the page check from the earlier file check, an isolated control
kept an extra strong reference to the private page (not the `FileData`) across
child exit. It failed specifically at `private backing page still held before
reap`. Combined build/boot log SHA-256:
`79f5d04076c4be626e1bac2248ea4eb5795b8370e9edd933d08bd98c3c76e55d`.
Neither run tracked a recycled physical address or measured a byte refund.

### Bounded allocator reissue check (local guest)

The opt-in M32b exit fixture writes a full private file page of `0xa5` and
checks all 4096 backing bytes before exit. It records the live private PageBuf's frame identity locally,
without logging it or keeping the page alive. After exit and before wait4 it
requests at most 16 zeroed PageBufs, retaining misses. A pass requires the
allocator to issue that exact frame again with all 4096 bytes zero. A net drop in allocated frames
would be aggregate evidence only and cannot satisfy the check. A miss is
inconclusive about leakage: an allocator may choose different free frames.
This checks one guest fixture, not a global reuse bound or tenant byte refund.

Run `FEATURES=exit-frame-probe bash scripts/run-qemu.sh` for this allocator-order probe. Ordinary boots do not require reuse within 16 allocations.

### Root CPU samples

`Sched::usage_at` combines the adopted root's baseline with its own runqueue
charges under the scheduler lock. `cpu_baseline_and_elapsed_are_root_local`
uses two scheduler instances with equal guest IDs, domain and base address;
saturating and draining one leaves the peer charging normally. `RootCpu.lean`
proves peer preservation and reset freshness given correctly attributed,
linearized samples. `scripts/verify-root-drain.sh` exercises the model and
Verus arithmetic.

Launch time, kernel cycles, idle cycles and `cpu.stat` monotonic clamping are
per charge domain. Syscalls and faults retain their entry billing slot through
return. `cpu_acct::raw_cycles` proves the split for given readings, including
an earlier clock reading and idle charges that precede syscall completion.
The protected guest checks all three victim counters stay unchanged across
the peer launch and that both tenants recorded kernel work.

These are independent atomic samples, not a coherent snapshot. Reuse requires
quiescence. Concurrent roots would need distinct domains and a proof of
attribution across switches, including idle intervals. Global workload
profiling is separate from this billing table.

Nested user, syscall and fault measurements use a cumulative exclusive-cycle
counter per CPU. The old global nesting stack could subtract overlapping AP
work from a BSP frame. `ExclusiveTime.lean` proves that each completed call
and all its children advance the local counter by exactly the inclusive
duration modulo 2^64; peer exits cannot change that counter. The premise is
well-nested, non-migrating frames with serialized local updates and children
fitting inside a parent shorter than one clock wrap. The model does not prove
interrupt timing, the TSC source or compilation of atomic operations. The
scheduler saves the idle billing slot before dropping its lock to wait.
