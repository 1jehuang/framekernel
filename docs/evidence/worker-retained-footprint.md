# Warm exec-worker retained footprint (local QEMU)

One QEMU/KVM vCPU, 8 GiB guest, no NIC, local NVMe image, 90 s quiet / 240 s total limits. The controller checked an exact `read` RPC response from `/bin/jcode server exec-worker`, froze the tree and dropped it with the worker still alive. It checked a second RPC, froze again, killed and waited for the original worker, sampled, then dropped that handle. The controller stayed alive throughout. No thaw or write-stress workload. Guest verdict passed, QEMU exited 33. One earlier boot stalled in firmware and yielded no samples.

| Phase | Handles | Allocated 4 KiB frames | Shared RO cache frames | Frozen controller table frames identified | Kernel heap requested bytes |
|---|---:|---:|---:|---:|---:|
| Controller only, snapshot path primed | 0 | 733020 | 191 | 0 | 2893169 |
| Worker warm | 0 | 802940 | 65914 | 0 | 7142724 |
| Frozen, worker alive | 1 | 802948 | 65914 | 2 | 7170437 |
| Dropped, worker alive | 0 | 802940 | 65914 | 0 | 7143964 |
| Second freeze, worker reaped | 1 | 802946 | 65914 | 3 | 7106956 |
| Dropped, worker still reaped | 0 | 798747 | 65914 | 0 | 7078427 |

* **Warm-up, not per-process RSS:** +69,920 allocated frames, including +65,723 shared-cache frames (256.73 MiB). The remaining 4,197 frames are unclassified. This measures the guest delta including process startup, loader and RPC, not a sum of private worker PTEs.
* **Incremental freeze with live source:** +8 frames (32 KiB), including 2 identified controller table frames, and +27,713 requested heap bytes. DROP reversed all 8 frames and 26,473 heap bytes. The 1,240-byte heap residual is not attributed. Zero cache delta.
* **Memory pinned after worker exit:** dropping the last handle released **4,199 frames (16.40 MiB)** and **28,529 requested heap bytes**. Three frames were identified controller table pages; the other 4,196 cannot be split into worker data, tables and other allocations by this probe. The 65,914 shared-cache frames remained. This is the observed marginal cost of retaining this tree after reaping its worker, not a per-session estimate for many snapshots.

Frame and heap counters are guest-wide. Heap requested bytes come from an already reserved kernel heap and are not additional physical pages to sum with the frame count. The table census only walks the frozen root controller, not all descendants. No synthetic witness page was installed. No tenant-visible counter added. Not QEMU host RSS, a hardware result, or a production worker capacity estimate.

Passing evidence: `target/live-worker.6Lhqj5dK/`, serial SHA-256 `285f4db89d3718d765d5f4950c78757a132d9745990ef18282f8f985ddc9e374`. Worker `target/hook-final-70b38ad08/jcode`, SHA-256 `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`. Private `retained-probe` EFI from `2ed9a855254b74765589e84040a923a8c9a9a479`, SHA-256 `a54ec38be565368422a04684791dc56c267b63324fafb1fa8c4492b2d9cab182`. Guest root tar SHA-256 `fe4e8377a4d6baab85bef1d23ccfdf751bd2ff86b76dedfb19543372b7dac532`.

Repeat using `LIVE_TRANSPORT=footprint PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh HEAD`, or select the above prebuilt EFI with `PEER_EFI` and `scripts/run-qemu-live-worker.sh` instead. The checker requires both RPCs and all six samples in order, not fixed byte counts.

## Descendant-inclusive replay

After reaping the worker, **4,034 distinct data frames and 163 primary page-table frames** were mapped by the frozen tree but neither mapped by a sampled live process nor pinned by the known immutable cache. These 4,197 candidates account numerically for all but **2 unclassified frames** of the observed 4,199-frame drop. Membership is based on mapping identity, not a proof of exclusive allocator ownership.

| Source state | Frozen roots | Frozen-only data | Frozen-only tables | Also live, not cached | Known cache | Frames released on DROP | Unclassified net difference |
|---|---:|---:|---:|---:|---:|---:|---:|
| Worker alive | 2 | 1 | 5 | 4,275 | 65,911 | 8 | 2 |
| Worker reaped | 2 | 4,034 | 163 | 84 | 65,911 | 4,199 | 2 |

Each row covers the controller and its frozen worker. The test-only census deduplicates current physical identities across all frozen roots, checks the active and parked live roots on one vCPU, and excludes cache entries first even if also live. Counts are disjoint. It walks primary user tables and backed 4 KiB user leaves including PROT_NONE. Huge mappings or PFNs outside fixture scratch capacity invalidate the sample. It does not walk KPTI companion roots or classify kernel allocations, non-PTE object ownership, or other pins. No attribution is made for the two-frame difference. Fixed 4 MiB scratch belongs to the test EFI, not per-snapshot memory. Neither addresses nor PFNs appear in its output.

Same pinned worker, local bounded QEMU only, exit 33 and both exact RPC responses passed. Serial `target/descendant.FHteQ9QS/target/live-worker.GPP5xRRO/serial.log` SHA-256 `15bd5085dda63a4b52b7975cc4495add68333d01c25ff8931c07d4f6dbb41670`, EFI SHA-256 `85c9b92d00721537fa226a5b298f1683b41dfaa399891f53b41f97f18de020c3`. Reproduce with the footprint revision runner above and this census revision.

## Zero-filled frozen-only data candidates

After the original worker was reaped, **259 of 4,034 candidate data frames were entirely zero** (6.42%, 1,036 KiB). The remaining **3,775** contained at least one nonzero word. With the original worker still live, the single candidate was nonzero. An all-zero classification requires all 512 words of the 4 KiB frame to be zero. The test image reads each eligible physical identity once and reports only aggregate counts. Neither the scan nor the checker changes mappings, page ownership, snapshot behavior, or sharing policy.

This is a point-in-time classification in one workload, not measured reclaimable memory, a production capacity estimate, or an argument for cross-tenant deduplication. The exclusions and ownership limits of the descendant census still apply. Reproduce with the footprint revision runner above at `6a07531`. Both exact RPCs, ordered samples, zero/nonzero partition checks and QEMU exit 33 passed locally under the same one-vCPU, 90 s quiet / 240 s total limits.
