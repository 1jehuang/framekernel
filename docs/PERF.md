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
