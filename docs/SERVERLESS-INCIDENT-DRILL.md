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

## Required acceptance evidence

Use disposable synthetic tenants A and B, never a real customer. On separate hosts, exercise healthy drain, abrupt loss after commit, loss before commit acknowledgement, stale source reconnect, corrupt or missing content, wrong tenant, and failed fallback startup. For each case record **old writer fenced**, **exact recovered manifest or explicit refusal**, **other tenant unchanged**, **at most one active writer**, **job status**, **off-host audit events**, and the observed recovery time and recovery point. Where the old host is gone, prove fencing at the independent control plane and storage authority, not by querying the host. Reviewers sign off only against measured recovery targets and real control-plane calls. A tabletop exercise is not sufficient.
