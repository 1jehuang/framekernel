# Retained live snapshot handles: marginal guest memory

A single warmed static guest process froze itself 16 times. It dirtied **one
4 KiB anonymous page** after each freeze, then dropped the handles in reverse
order with the source still alive. This measures the marginal cost of handles
under controlled writes, **not** Jcode processes, independent tenants, idle
workspaces, serialized snapshots, host RSS or bare-metal density.

Local QEMU/KVM, q35, one vCPU, 2 GiB, no NIC. Deltas from just after a warm-up
freeze/drop, sampled before returning to the guest from the stats ioctl:

| Live handles | Allocator frames Δ | Witnessed private payload | Private table frames | Shared CAS frames Δ | Unclassified frames Δ | Kernel heap requested bytes Δ |
|---:|---:|---:|---:|---:|---:|---:|
| 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| 1 | 9 | 1 | 1 | 0 | 7 | 6,475 |
| 2 | 18 | 2 | 7 | 0 | 9 | 12,950 |
| 4 | 36 | 4 | 19 | 0 | 13 | 25,900 |
| 8 | 72 | 8 | 43 | 0 | 21 | 51,800 |
| 16 | 144 | 16 | 91 | 0 | 37 | 158,896 |
| After all drops | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

The descending 8, 4, 2 and 1 handle samples matched the corresponding ascending
samples. At 16 handles this was 576 KiB of newly allocated frames, of which
64 KiB was physically witnessed private payload. The probe translates the known
anonymous page in each frozen PML4, excludes the live source's frame and counts
distinct physical frames, not PTEs. The table census walks each primary root and present user-accessible links,
never huge leaves or kernel-half slots. It counts distinct table frames seen in
exactly one frozen root, excluding every table identity seen at the warmed
baseline or in the current source. At 16 handles that directly identifies 91
table frames (364 KiB), leaving 37 frames (148 KiB) unclassified. Shadow roots,
shared tables and other payload are not inferred from the remainder. Shared CAS is the shared read-only page cache
entry count, not a count of each mapping. The heap counter tracks requested
bytes within an already reserved arena. Do **not** add it to frame bytes or
assume the heap cost grows linearly.

Reproduce using `scripts/run-qemu-retained-handles.sh 859820a`. The runner
exports the tracked revision, builds a test-only EFI, records image and firmware
hashes, bounds the QEMU run to 180 seconds, and saves raw serial and CSV under
the printed `target/retained-handles.*` directory. The probe prints no physical
addresses and introduces no production syscall or tenant-visible counter.

Before table attribution, two independent boots (`0d87244` and `8c3384a`, QEMU 11.1.4) produced identical
CSV deltas at all 11 sampling points. The latter checker also requires exact
post-drop return to baseline.
# Offline replay of retained counters

`retained-handles-replay.txt` contains the eleven counter records and completion line from `target/retained-retry.9g1PiAY3/serial.log`, with CRLF normalized to LF. The complete serial SHA-256 was `a1e869c9b8cfcb4b2e7168c349bea9642e6431badf9fefe48d92b82ca56b4367`; this is not the digest of the excerpt. Run `bash scripts/test-retained-handle-replay.sh` to check the peak row and rejection of a contradictory failure. This replays one process's measurements, not a new boot or a tenant-density test.
