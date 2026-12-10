# Local theorem audit at 74a63a86

`verdicts.txt` is the full audit output from a clean local build of
`74a63a86d9dbad5f4ebaa5bc93febb68e08fc1aa` (71 jobs). Its SHA-256 is
`4540836b68515b033a4da5a6354f8c5ab418a9cda3ce92ea263f9472f9c16d7f`.

From the repo root, run `python3 scripts/check-lean-audit-output.py proofs/lean/RkProofs/Audit.lean docs/evidence/lean-audit-74a63a86/verdicts.txt` using the inventory and checker at the recorded revision. Expect 24 theorem verdicts. Replaying this file does not rebuild proofs or exercise Rust linkage.

For a fresh build, use the pinned toolchain and an authorized checkout of the dependency at its lockfile revision. From `proofs/lean`, require `lake build` and `lake env lean RkProofs/Audit.lean` to exit successfully, then run the checker on that run's output. This record is local evidence, not a hosted proof verdict.
