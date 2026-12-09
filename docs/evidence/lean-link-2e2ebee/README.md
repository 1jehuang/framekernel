# Local Lean–Rust linkage replay

The local run of `scripts/verify-lean-link.sh` exited 0. `verdicts.txt` is an excerpt, not the raw transcript. The full local transcript `link-direct-sites.log` had SHA-256 `def53f8f32e29a5af0d0c2e20517adeafe1188f3a78ea512ba7bcbdea2b3f95d`.

To reproduce, check out `2e2ebee`, use its pinned Lean toolchain and an authorized checkout of the exact dependency in `proofs/lean/lake-manifest.json`, and run `scripts/verify-lean-link.sh` from the root. Require exit 0, not just a matching excerpt. The original used an offline scratch checkout; the driver, cost extractor, snapshot extractor and driver, HAL cost module and theorem module, and pathwalk source were compared byte-for-byte with the commit. This was not a hosted CI job.

The munmap control adds a direct named table allocation where the transitive cost set already permits page-table allocation. Its rejection checks sensitivity to that direct source change; it does not establish a runtime allocation count or measured cycle bound.
