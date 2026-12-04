# Performance notes

## Cold boot (QEMU/OVMF, 2 vCPU, KVM), be190de

`hal::boottime` prints `[boot]` lines at the verdict (TSC from the
`efi_main` handoff).

| phase | before | after |
|---|---|---|
| firmware (reset -> efi_main, OVMF) | ~1.3-1.8 s | not ours |
| ExitBootServices (firmware teardown) | 57 ms | 60 ms |
| SMP INIT-SIPI (1 AP) | 368 ms | 25 ms (10 ms INIT once + 10 ms PIT TSC calibration) |
| LAPIC timer selftest | (in above) | 25 ms |
| PCI scan (256 buses, port I/O) | | 2 ms |
| NVMe/tar selftests before paging::init | ~90 ms | ~90 ms (test harness, not prod boot) |
| **handoff -> first user instruction** | **533 ms** | **218 ms** |

SMP was ~2M PAUSEs per AP; on a 96-vCPU metal host that was seconds.
Next: drop or defer the boot selftests (NVMe tar, timer) in production
builds (~115 ms), use CPUID 0x15/0x16 or the hypervisor TSC leaf to skip
PIT calibration on AMD, and keep serial logging off the boot path on metal
(115200 baud is ~7 ms per 80-char line).

## Compile workloads: where time goes (QEMU, 30c09a7, `[acct]`)

`cargo build` (449 ms) and `cargo test` (891 ms) fixtures, cycles exclusive:

| rank | cost | share (test) | Linux equivalent | fix |
|---|---|---|---|---|
| 1 | futex: 265k calls, avg 2.0k cyc | 14% | sleeps; far fewer wakeups | real blocking wait queues (guppy scheduler) and wake only on change |
| 2 | read: 164k calls, avg 2.0k cyc, read_bytes=0 | 9% | jobserver read blocks | many are EAGAIN/empty polls: block instead of spinning |
| 3 | poll: 50k calls, avg 2.8k cyc | 3% | same | same |
| 4 | clock_gettime: 187k syscalls, avg 450 cyc | 2% (+ entry/exit in user) | **vDSO, 0 syscalls** | add vDSO (`AT_SYSINFO_EHDR`) with TSC-based clock_gettime/gettimeofday/time |
| 5 | write: avg 106k cyc, ftruncate avg 2.1M cyc | 2% | page cache, O(bytes) | whole-file `Arc<[u8]>` copy per write: move tmpfs data to `FileData` frames (in progress) |
| 6 | madvise: 1.1k calls, avg 65k cyc | 2% | | batch TLB flush, range unmap |
| 7 | shared_hit page fault avg 6.4k cyc vs anon 1.8k | 2% | ~1k | shared CAS lookup cost; fault-around already maps 112k pages |
| 8 | exit_group avg 1.4M cyc | <1% | | address-space teardown |

User time is 55% in both, syscalls 38%, faults 5%. Kernel heap holds
~800-900 MB of tmpfs file data during the suite (`heap=` in `[workload]`),
which `FileData` moves to frames.

## A/B methodology: per-build code-layout variance (qbench, KVM)

Two rk builds can differ by up to ~10% on whole-workload cycles (nested
KVM) even when the changed code never runs, so an rk-vs-rk `scripts/qbench.sh`
A/B needs an A/A control (same rev plus a trivial layout perturbation,
interleaved) and, for a hot-path claim, a direct in-guest rdtsc around the
changed code. Evidence (symlinks, P1.1): `53e452f` vs `717305e`, n=16, showed
cargo-test p50 +10.7% and mount-ns +10.7%, yet no benchmarked workload creates
a symlink. Base `3a12e1c` vs the same rev plus a 1 KiB padding fn (`602866c`),
n=24/40, stays within +/-2.5% p50. In-guest rdtsc around path
canonicalisation (base vs `b454699`) puts the change at <= 0.05% of workload
cycles (cargo test +0.007%, cargo build +0.026%, rustc +0.033%), and `[acct]`
per-syscall averages for openat/statx jitter +/-1-10% between `b454699` and
`f01fc67`, whose fast paths differ only by one removed lock. Separate
`[bench-sample]` serial logs per boot need distinct rev prefixes (8..12 chars)
because `qb-<rev>.serial.log` is overwritten when a rev repeats.

## CAS shared_hit fault-around (cf0abef)

The window is now one leaf-table walk (`paging::occupied_mask`) plus one
`SHARED_RO_PAGES` range scan, instead of 16 `translate` calls and 16 BTreeMap
gets made under the global lock. QEMU/KVM `run-qemu-rustc`, two interleaved
A/B runs (3852bbc vs 300dbcb, cf0abef~1 vs cf0abef), 20 boots per side:

| metric | base median | cf0abef median | diff | 95% bootstrap CI |
|---|---|---|---|---|
| `[acct] pf shared_hit` cyc/fault | 5647 | 3560 | -2087 (-37%) | [-2502, -1762] |
| total kernel-side sys, Mcyc | 5497 | 5261 | -236 (-4.3%) | [-1245, +169] (n.s.) |

Every boot with the change has a lower shared_hit cost than every base boot
except one (5414). About 8.3k shared_hit faults per build put the saving at
roughly 17 Mcyc, which is below the noise of total sys.

## Negative: per-VA local flush for 9..32-page unmap batches (1896d8d, not landed)

The change sent one shootdown round per unmap batch of up to 32 pages, and
invalidated each page locally (INVLPG/INVPCID-addr, both PCIDs) instead of
doing one full local flush. QEMU nested KVM, `run-qemu-rustc`, base cd0f4cc
(5e4731e root scoping), 20 boots per side, two interleaved jobs:

| metric | diff (median) | 95% bootstrap CI |
|---|---|---|
| kernel-side sys, Mcyc | +101 | [+7, +191] |
| syscall cycles, Mcyc | +76 | [+26, +159] |
| user cycles, Mcyc | +11 | [-22, +28] |
| page faults / TLB shootdowns | identical (97032 / 1267) | |

The number of remote rounds did not change. Under nested KVM, up to 64
per-VA local invalidations cost more than one full local flush. Retry on
metal, where INVPCID does not trap, and only together with per-VA remote
responders.

## Re-measurement with the round-interleaved harness (5bd5814, 2026-12-04)

Before 5bd5814, `scripts/qbench.sh` kept one boot per rev, so earlier qbench
"n=N" A/Bs came from a single boot, and batch drift on the cloud nested-KVM
runner is 10-20%. Each pair below was rerun with `scripts/qbench.sh A B` from
harness rev 7415003: 5 boot rounds, order reversed each round, pooled per rev
(build n=40 = 5 rounds x 8), and a round-resampled bootstrap 95% CI.
A/A control (7415003 vs itself): every workload "no difference" (build d50
-14.8% CI [-24.0,+0.8]), so effects smaller than ~15% on build stay unresolved.

| claim | rerun | verdict |
|---|---|---|
| symlinks 717305e vs 53e452f: cargo-test +10.7%, build +4.3% | every workload n.s. (cargo-test -2.1% [-17.5,+27.1]) | withdrawn (it was layout or drift noise, as the section above says) |
| be01bcd atomic symlink flag "no faster" | every workload n.s. (cargo-test +0.3% [-5.5,+11.1]) | confirmed (no measurable change) |
| 2c31e99 NVMe MSI-X completions A/B | every workload n.s. (cargo-test +1.9% [-15.4,+14.2]) | unconfirmed (no wall-time effect resolvable on nested KVM) |
| d740021 sched: build -2.3% (n=7) | cargo build 700.9 -> 550.7 Mcyc, -21.4% [-23.1,-7.1], n=35/35. cargo test -2.6% [-10.2,-0.1]. lld-wrap leak +909 frames per run on base, 0 on d740021 | confirmed (faster, and the -2.3% was an underestimate). Old revs predate the qbench-stats line format, so the CI comes from the same per-round bootstrap applied to raw `[workload]` cycles |
| 1896d8d per-VA unmap flush, +101 Mcyc sys (section above), and koala's ranged DONTNEED dropped as a regression | qbench wall time every workload n.s. (cargo-test +6.5% [-20.8,+24.0]) | the sys negative came from 20-boot run-qemu-rustc, not qbench, so it stands. The DONTNEED "regression" is unconfirmed on wall time, so re-check it before abandoning it |
| cd0f4cc per-root shootdown scope, "nothing else measurable" (c8c4543) | rustc_version -32.6% [-45.8,-23.8] (n=40). fork_private -22.7% and syscall_accept -19.0% (n=5, flagged). Every other workload n.s. | revised: rustc_version is faster at default smp. The IPI counts stand |
| f6438cb TLB root scope (+23% / -14% cargo-test) | re-measured separately by humpback | pending |
