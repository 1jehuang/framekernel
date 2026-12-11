# Serverless execution incident and fallback drill

**Status: procedure to rehearse, not an implemented control or a passed gate.** Keep untrusted work on the existing microVM pool. A successful same-host thaw or a valid image seal does not demonstrate off-host workspace recovery. Do not send a Framekernel RAM image directly to an incompatible runtime.

## Contain before recovery

1. Suspend new placement on the affected host. Authenticate the operator, identify the tenant, workspace, host, execution generation and last independently acknowledged workspace commit. If the scope of an isolation failure is unknown, quarantine the host, not just the reporting tenant.
2. Fence the old worker's authority to accept jobs, report results, access storage and publish workspace generations. Confirm stale requests are rejected, including requests already in flight. If fencing cannot be confirmed, do not activate a replacement writer. A kill request or a timeout is not proof the writer stopped.
3. Preserve off-host, access-controlled evidence: boot image identity, policy generation, placement decision, accepted and rejected operations, commit IDs, timestamps and operator identity. Do not put keys, model credentials, tenant file contents or raw memory into ordinary logs. For suspected host compromise, distrust new snapshots from that host and follow the credential-revocation procedure.

## Recover a workspace, not an old command

4. Select a known-good, authorized off-host commit. Validate its manifest, tenant binding, base image identity and referenced content before restoring into a **private** microVM workspace. Verify changed and untracked files, deletions, modes, links and binary contents. Check that another tenant's workspace and the importer's base were not modified. Never report a partial restore as success.
5. Run a read-only smoke check. Only then issue a fresh execution generation and atomically grant that generation write authority. Do not automatically replay interrupted commands with external side effects. Report interrupted jobs and distinguish the last durable commit from unacknowledged changes. If no trusted recovery point exists, stop and escalate rather than starting an empty workspace under the old identity.
6. Retain the source and prior recovery point under incident retention policy. Do not destroy the only copy as part of the drill. Route new work to the microVM pool until the original failure is fixed, reviewed and reproduced as a passing regression.

## Content identity is not a writer fence

The trusted local store's `--expected-head` compares **content digests**, not execution generations. If the head advances from A to B and later returns to the identical bytes A, a delayed publisher presenting the first A as its expected head can succeed. Restoring old content is legitimate; it must not restore an old worker's authority. For the stale-reconnect drill, include this A → B → A sequence and require the independent authority to reject the retired generation even when its expected digest matches. A store-only successful comparison does not pass the drill.

## Required acceptance evidence

Use disposable synthetic tenants A and B, never a real customer. On separate hosts, exercise healthy drain, abrupt loss after commit, loss before commit acknowledgement, stale source reconnect, corrupt or missing content, wrong tenant, and failed fallback startup. For each case record **old writer fenced**, **exact recovered manifest or explicit refusal**, **other tenant unchanged**, **at most one active writer**, **job status**, **off-host audit events**, and the observed recovery time and recovery point. Where the old host is gone, prove fencing at the independent control plane and storage authority, not by querying the host. Reviewers sign off only against measured recovery targets and real control-plane calls. A tabletop exercise is not sufficient.
## Record one row per scenario

Copy this blank table into the drill record. **Not run** means there is no acceptance evidence; do not convert an unobserved operation into a pass. Use opaque audit IDs rather than credentials or tenant contents.

| Scenario | Independent fence evidence¹ | Workspace result² / peer unchanged | Writer overlap / interrupted job disposition | RTO / RPO³ | Off-host audit IDs |
|---|---|---|---|---|---|
| Healthy drain | Not run | — | — | — | — |
| Loss after acknowledged commit | Not run | — | — | — | — |
| Loss before commit acknowledgement | Not run | — | — | — | — |
| Stale source reconnect | Not run | — | — | — | — |
| Corrupt or missing content | Not run | — | — | — | — |
| Wrong tenant | Not run | — | — | — | — |
| Failed fallback startup | Not run | — | — | — | — |
| Fix candidate passes the release gate before re-admission (`scripts/release-gate.sh <rev>`: light-gates, check-proof-wiring, run-qemu, verify-verus, kani-safety on a clean archive of the fix revision; receipt `target/release-gate/<rev>.txt`) | Not run (gate script and its `--selftest` exist; no fix candidate has been gated) | — | — | — | — |

1. Record separate decisions for job acceptance, result submission and storage publication under the old generation, including an in-flight operation. Record the replacement write grant separately. Correlate authority-side sequence numbers or trace IDs to establish fence-before-grant order; timestamps from different guest clocks are insufficient.
2. Record the last independently acknowledged commit, selected manifest digest and verified restored digest, or the explicit refusal and evidence that no writer became active. For loss before acknowledgement record the independently observed publication outcome rather than assuming success or loss.
3. State the recovery targets before running. Record the timing boundaries and clock source, and the last acknowledged work actually recovered. On refusal, record time to refusal, not a successful recovery time.

### Distinguish a delayed reply from a late commit

Use two distinct request IDs in the stale-source drill. For the first, let the storage authority commit the old writer's request **before** the fence, but delay delivery of its reply until afterward. Its earlier commit must remain in the audit history; the late reply is not evidence of a second commit. For the second, pause the request before the authority changes the workspace head. Confirm the fence, then resume that request with the old generation. It must not change the head, even if its expected digest matches again.

For each request record its ID, execution generation, authority-side commit or refusal, and resulting head. Read back the head independently after both requests settle. A client timeout or error is insufficient: if the authority cannot establish whether a write committed before the fence, leave the outcome **unverified** and do not grant replacement writes. These are drill instructions, not results.

### Failed fallback startup: verify that no writer was granted

In the synthetic drill, stop the replacement at its read-only smoke check, after the old generation has been fenced but before the replacement is granted writes. Record the failed attempt ID and the time to refusal. From the independent authorities, check that the old fence still holds, the failed attempt received no write grant or job, and the workspace head and peer workspace are unchanged. A missing guest startup message is not evidence for any of these checks.

If a retry is part of the drill, give it a distinct attempt ID. Verify the selected manifest again and record its smoke check and grant separately. Report the initial refusal even if the retry succeeds; for eventual recovery, measure elapsed time from the original interruption, not from the retry. If the grant history is unavailable, leave writer exclusion unverified rather than recording zero overlap.
