# Shared-metal serverless release candidate contract

Engineering acceptance targets, not measured results, a customer SLA, or authorization to deploy. Pin this file's revision before collecting candidate or baseline measurements. If a target changes, preserve the failed run and measure again. The release owner and independent security reviewer must explicitly accept the exclusions before opening untrusted admission.

## What the tenant controls

Two mutually distrustful tenants can run arbitrary native x86-64 Ring 3 code concurrently. Either can choose syscall arguments, addresses, file contents, network input, scheduling pressure, and the timing of fork, cancellation and snapshot requests. They need not use the Jcode client. Treat uploaded images, descriptors, manifests and restored bytes as untrusted. Include retries, partial failures, delayed CPU acknowledgements and device completions, host loss, and an overlapping well-behaved peer.

Protect the peer's bytes, handles, workspace, snapshots, credentials, quota, billing and ability to make progress. A timed-out device is not a stopped device. When quiescence cannot be established, deny admission or retain frames and drain the host; do not transfer them. Bound retained resources or stop accepting work on the affected host. An allowed network endpoint is not automatically a safe proxy. Control-plane keys never enter the worker's address space, mounts, images, or logs.

## Boundary and exclusions

Scope: one Jcode exec-worker per environment; six routed tools (`bash`, `read`, `write`, `edit`, `apply_patch`, `agentgrep`); concurrent calls, cancellation, shell hooks, stdio MCPs, CLI subprocesses and scoped IPv4 egress. Include the start/status/stop/destroy and snapshot APIs, tenant authorization and off-host recovery. Unsupported ABIs, network families and snapshot object types must reject without publishing partial state. This is not a claim of Linux compatibility beyond the exercised and specified surface.

Assume the specified CPU, IOMMU and device operations honor their documented completion semantics, the compiler implements the proved source semantics, and trusted firmware, host operator and control plane are not malicious. Inventory each assumption against its implementation and pinned artifact. Physical attacks and a compromised control plane are outside this contract. Architectural disclosure, cross-tenant SMT execution and missing required switch barriers are **not** exclusions. Residual timing/cache channels are not claimed eliminated: document exposure and mitigation, obtain review, or keep the affected tenants on separate hosts. No opt-out IOMMU build qualifies.

### Recording the scope decision

Before measurement, copy this table into the candidate record and pin the contract revision, clean source revision, EFI digest, hardware/firmware configuration and intended admission stage. This is a template: **no exclusion is accepted here**. For each row record the evidence reviewed and the decision of both named people, with dates and references to their approvals. An empty cell, a role name without a decision, or a passing test is not approval.

| Assumption or exclusion | Candidate evidence and remaining exposure | Release owner decision | Independent security reviewer decision |
|---|---|---|---|
| CPU, IOMMU and device completion semantics | Pending | Pending | Pending |
| Compiler and linked artifact implement verified semantics | Pending | Pending | Pending |
| Trusted firmware, host operator and control plane; physical attacks excluded | Pending | Pending | Pending |
| Residual timing/cache channels and tenant placement restrictions | Pending | Pending | Pending |

For the control-plane row, record whether the launcher can assign a previously used memory-charge domain to a different tenant. If reuse is forbidden, name the enforcement point and attach a candidate test showing refusal before launch. If reuse is supported, show the successor's available quota with retained cache pages and verify that later eviction refunds the correct owner once. A fresh session ID is not evidence of a fresh charge ledger (see `MEMCG-PEER.md`). The [private workspace quota replay](evidence/exit-quota-c3ab86c3/README.md) measures logical disk blocks, not available memory frames. Do not use that result as the launcher refusal or charge-transfer test.

Record disagreements and restrictions rather than treating them as waivers. Keep mutually untrusted admission closed if any decision is missing. Even a completed scope record does not satisfy the hardware, performance or operational gates below.

## Candidate thresholds to test

| Observable | Engineering gate |
|---|---|
| Cold kernel boot, UEFI handoff to worker-ready marker | p50 ≤ 100 ms, p99 ≤ 250 ms; report provisioning and runtime-to-first-result separately |
| Local freeze and local thaw of an idle worker with a 1 GiB unchanged workspace | Each p99 ≤ 25 ms; include foreground reclamation, exclude off-host serialization only if reported separately |
| Warm worker tool RTT, runtime dispatch to complete result | For each of six fixed tool fixtures, p50 and p99 ≤ 1.10× matched microVM baseline; report absolute latency as well |
| Idle execution memory | Incremental **resident private** RAM ≤ 1 MiB per frozen tenant over 1,024 tenants; separately report total host delta, shared cache, kernel metadata and durable storage |
| Peer progress | With one quota-saturating tenant, a second tenant's fixed read-tool p99 ≤ 2× its isolated p99; no lost results or missed cancellations |
| Cancellation | p99 ≤ 2 s from accepted cancellation to reaped target group; zero live descendants at success; overlapping peer result preserved |
| Durability | Zero missing acknowledged commits, zero cross-tenant restores; after host loss a 1 GiB committed fixture is restored byte-identically and answers a read within 120 s of replacement-host readiness |

Use identical Nitro host type, core count, tool binaries, payloads and storage configuration for candidate and baseline. Record clean source revision, image digest, boot flags, sample count, seed, host type and raw samples including timeouts. Test concurrency 1 and 16 for tool RTT; use at least 1,000 samples per tool per arm and 100 independent observations per boot/freeze/thaw or cancel percentile. Use nearest-rank percentiles; never discard failures as outliers. Exercise at least two physical hosts for recovery. A missing comparison, failed correctness check or unmeasured threshold is **not a pass**. No paid run is implied by this document.

### Checking raw warm-tool RTT samples

Predeclare the sample count per arm, tool and concurrency, then run
`python3 scripts/check-worker-rtt.py samples.csv --planned-per-stratum 1000`.
CSV columns, in order: `arm,tool,concurrency,sample,status,elapsed_ns`.
Use `candidate` and `microvm`, the six tool names above, concurrency `1` and `16`,
and a zero-based request index assigned **before dispatch**. Record every
planned request, including errors and timeouts. `ok` means the expected tool
result was validated; elapsed time is positive integer nanoseconds from dispatch
to that result, not kernel CPU time. The checker requires all 24 strata, rejects
missing, repeated and failed requests, and reports both absolute percentiles
and the threshold comparison. Tests: `python3 scripts/test-worker-rtt.py`.
This checks supplied numbers only. It cannot authenticate the collector, prove
concurrency, or establish matched hardware, binaries, fixtures or image provenance.
Existing boot workload timings are not substitutes for these RTT observations.

### Checking cancellation samples

Run `python3 scripts/check-worker-cancel.py samples.csv --planned 100` with the predeclared count. Columns: `sample,accepted_ns,reaped_ns,live_descendants,peer_result,status`. Assign zero-based sample IDs before dispatch. Use one monotonic clock for both timestamps. Report `reaped` only after group teardown and `matched` only after validating the overlapping peer's result. Preserve timeouts and errors as failed rows; they invalidate the run, even in the slowest one percent. The checker validates supplied samples, not their provenance, independence, process census or actual peer overlap. Replay its synthetic boundary tests with `python3 scripts/test-worker-cancel.py`.

### Checking cold worker boots

Predeclare at least 100 independent cold boots. Run `python3 scripts/check-worker-boot.py samples.csv --planned 100`. The CSV header is `sample,provision_start_ns,handoff_ns,worker_ready_ns,first_result_ns,status`. Assign the zero-based sample ID before provisioning. Record all four events on one monotonic observer timebase; do not subtract guest TSC from host wall time. `matched` means the first worker request returned the expected result. Missing, failed or timed-out boots invalidate the run. The gate applies the 100 ms p50 and 250 ms p99 budgets only to handoff-to-ready, and reports provisioning and ready-to-first-result separately. `python3 scripts/test-worker-boot.py` exercises the checker, not a candidate. Source revision, ready marker identity, cold-boot independence, clock provenance and Nitro host receipts must be established separately.

## Release decision

A candidate revision is not releasable unless `scripts/release-gate.sh <rev>` reports GREEN: light-gates, check-proof-wiring, run-qemu (local QEMU), verify-verus and kani-safety (mem64 runner, `RK_NO_LAUNCH=1`, never launching one) all exit 0 on a clean tree of exactly that revision, with one receipt line per gate in `target/release-gate/<rev>.txt`. A missing, skipped or duplicated gate is RED (`scripts/release-gate.sh --selftest`). This is a necessary proof/boot gate only: it does not cover the Nitro bare-metal, performance or operational gates above. Status: first GREEN run on a9ec37bb (2026-12-11, all five gates rc=0; local QEMU + mem64 runner, no AWS launch). That is proof/boot evidence for that revision only, not a release decision.

Before assessing the snapshot latency gate, run `python3 scripts/check-worker-snapshot-latency.py samples.csv --planned 100` (or the larger predeclared count). CSV columns are `sample,workspace_bytes,freeze_start_ns,frozen_ns,thaw_start_ns,thawed_ns,status`. Assign IDs before dispatch. Use one monotonic observer clock, include foreground reclamation, and mark `matched` only after checking the resumed worker's response and unchanged workspace. Record failures even if a duration is unavailable. Freeze and thaw each have their own 25 ms p99 budget; the interval between them is not charged to either. The checker evaluates submitted data, not fixture identity, sample independence, or hardware provenance.

The thresholds are additional to, not substitutes for, every applicable row of `SERVERLESS-VERIFICATION-TODO.md`. Only the release owner may authorize progression from operator-only to trusted allowlist to mutually untrusted tenants. Keep same-candidate proof, QEMU, Nitro and independent review receipts together. Rehearse admission shutdown, drain, restore and microVM fallback before promotion.
