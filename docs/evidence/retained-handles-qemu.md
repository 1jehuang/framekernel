# Retained live snapshot handles: marginal guest memory

A single warmed static guest process froze itself 16 times. It dirtied **one
4 KiB anonymous page** after each freeze, then dropped the handles in reverse
order with the source still alive. This measures the marginal cost of handles
under controlled writes, **not** Jcode processes, independent tenants, idle
workspaces, serialized snapshots, host RSS or bare-metal density.

Local QEMU/KVM, q35, one vCPU, 2 GiB, no NIC. Deltas from just after a warm-up
freeze/drop, sampled before returning to the guest from the stats ioctl:

| Live handles | Allocator frames Δ | Witnessed private frames | Shared CAS frames Δ | Unclassified frames Δ | Kernel heap requested bytes Δ |
|---:|---:|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 9 | 1 | 0 | 8 | 6,475 |
| 2 | 18 | 2 | 0 | 16 | 12,950 |
| 4 | 36 | 4 | 0 | 32 | 25,900 |
| 8 | 72 | 8 | 0 | 64 | 51,800 |
| 16 | 144 | 16 | 0 | 128 | 158,896 |
| After all drops | 0 | 0 | 0 | 0 | 0 |

The descending 8, 4, 2 and 1 handle samples matched the corresponding ascending
samples. At 16 handles this was 576 KiB of newly allocated frames, of which
64 KiB was physically witnessed private payload. The probe translates the known
anonymous page in each frozen PML4, excludes the live source's frame and counts
distinct physical frames, not PTEs. Other private pages and page tables may be
in the unclassified remainder. Shared CAS is the shared read-only page cache
entry count, not a count of each mapping. The heap counter tracks requested
bytes within an already reserved arena. Do **not** add it to frame bytes or
assume the heap cost grows linearly.

Reproduce using `scripts/run-qemu-retained-handles.sh 8c3384a`. The runner
exports the tracked revision, builds a test-only EFI, records image and firmware
hashes, bounds the QEMU run to 180 seconds, and saves raw serial and CSV under
the printed `target/retained-handles.*` directory. The probe prints no physical
addresses and introduces no production syscall or tenant-visible counter.

Two independent boots (`0d87244` and `8c3384a`, QEMU 11.1.4) produced identical
CSV deltas at all 11 sampling points. The latter checker also requires exact
post-drop return to baseline.
