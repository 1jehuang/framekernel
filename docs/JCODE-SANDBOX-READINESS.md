# Readiness criteria: Framekernel as the Jcode execution sandbox

Status: criteria only, 2026-12-04. None of the gates below is fully met yet.

End-to-end proof and release checklist: [Serverless verification TODO](SERVERLESS-VERIFICATION-TODO.md).

## Context

Jcode's serverless design (`jcode/docs/SERVERLESS.md`) splits the agent into a
runtime (model loop, session) and an execution environment that runs
`jcode server exec-worker`. The worker carries the workspace tools (`bash`,
`read`, `write`, `edit`, `apply_patch`, `agentgrep`) over newline-delimited
JSON to the runtime. Framekernel is the intended long-term host for that worker
on AWS `.metal`. Until it passes these gates, environments run on the
interim microVM pool.

"Ready" is staged. Each stage needs every gate of the stages before it.

## Stage 1: internal dogfood (operator's own account only)

Functional, all in the guest, scripted and repeatable:

1. `scripts/jcode-acceptance.sh` passes: Jcode builds from source in the guest
   (or a prebuilt worker binary is run), and the exec-worker answers `call`,
   `cancel` and `result` frames for all six routed tools.
2. Concurrent tool calls run in one worker (tokio multi-thread) without
   deadlock or lost results. Cancel kills the command's whole process group.
3. Unmodified `bash`, `git`, `rg`, `python3`, `node`, `ssh`, `rsync`, `curl`,
   `tar` work for the common agent paths: pipelines, redirects, background
   jobs, `git clone/commit/push`, a 10+ minute command.
4. Outbound networking from the guest: DNS, TCP, TLS to `runtime.jcode.sh`
   (worker connects back), HTTPS git, and `justrust remote test` to the build
   fleet with the checkout under `/home`.
5. Workspace persistence: freeze, thaw on a different boot, and the checkout
   comes back with uncommitted and untracked files byte-identical.
6. The "General scheduling and concurrency" README checkbox is checked.

Ops:

7. Disposable `.metal` acceptance run (bounded TTL, verified termination)
   that includes items 1 to 5, not only rustc/cargo.
8. Start, stop, destroy and status driven by an API the Jcode runtime can call,
   with logs and per-tenant CPU/RAM metrics exported off the host.

## Stage 2: allowlisted trusted users

Isolation is still not proven, so only users we would trust with a shared
Linux host. Adds:

9. Two or more tenants on one host: no tenant can read, write, signal, map or
   observe another tenant's files, memory, processes, PIDs, sockets or
   snapshots. Covered by an adversarial cross-tenant test suite, not only
   unit tests.
10. Tenants cannot reach the instance metadata service (IMDS), the host
    control plane, or each other over the network. Egress policy enforced in
    the kernel. **Partial:** tenant AF_INET TCP connect, UDP connect and
    explicitly addressed UDP sends reject direct IPv4 IMDS (`169.254.169.254`)
    on every port before routing. Connected writes use the selected peer.
    Trusted boot probes use a separate kernel network path before NIC handoff.
    Since `7f17f84`, tenants cannot bind the host NIC address or use that
    address as a local loopback alias. At `3df2f18`, independent execution
    roots and restored trees have separate AF_INET loopback queues and port
    reservations. Ordinary children share the parent namespace. The external
    NIC, its egress port space, and network wakeups remain shared. New tenants and restored trees deny external IPv4 by default.
    A trusted launcher can grant exact TCP or UDP address-and-port tuples. Fork inherits those grants.
    This is not authenticated control-plane provisioning, bandwidth isolation, or protection against an allowed proxy. IPv6 sockets are not
    supported and would need an equivalent policy before enablement.
11. Per-tenant limits enforced and tested under abuse: memory, CPU share,
    PIDs, open files, disk, network bandwidth. One tenant's fork bomb, OOM or
    disk fill does not degrade others beyond a stated bound.
12. Kernel crash or host loss does not lose committed workspace state:
    snapshots are durable off-host (S3) and restore on another host.
13. Kernel updates roll out without losing workspaces (drain, snapshot,
    reboot, thaw).
14. Measured against the microVM baseline on the same instance type: cold
    start, per-tool-call latency, idle RAM per tenant, and a real Jcode session.
    No regression that a user would notice, or a stated tradeoff.

## Stage 3: general availability (untrusted users)

15. The P0 obligation ledger (`docs/P0-VERIFICATION.md`) is closed:
    page-table ownership, mapping stability, usercopy/fault, privilege
    transitions and DMA isolation proved end to end, not only bounded harnesses.
16. Side-channel mitigations from the README (core scheduling, IBPB/VERW on
    cross-tenant switch) are enabled and their overhead measured on `.metal`.
17. Syscall fuzzing (e.g. syzkaller-style) and targeted LTP suites run
    continuously with no open escape or panic findings.
18. An external security review of the isolation boundary, with findings
    fixed.
19. An incident path: per-tenant kill switch, audit logs, and a documented
    fallback to the microVM pool that moves workspaces without data loss.

## Where things stand (2026-12-04)

- Met or mostly met: offline cargo build/test in QEMU, a disposable `.metal`
  run with rustc and cargo, ENA networking on `.metal`, freeze/thaw engine,
  per-session PID spaces, IOMMU in QEMU.
- Open for Stage 1: items 1, 2 (threads of a process do not run in parallel
  yet, see `docs/THREAD-SMP.md`), 5 as an end-to-end test, 6, 7 and 8.
- Stage 2 and 3 gates are open.

Update this file when a gate passes, with the commit and run that proved it.

### Node through the prebuilt worker (local QEMU, 2026-12-08)

A real worker `bash` request ran the installed Node v22.23.5 ELF with `--jitless`.
Using `node:fs/promises`, it read a worker-created input and wrote the uppercased
contents plus the runtime version. A separate worker `read` request observed the
result. Default JIT mode **did not pass**: V8 aborted in `OS::SetPermissions`
while allocating executable code. The test does not relax W^X, substitute a
runtime, or exercise native MCP discovery. No Nitro hardware was tested.

Replay with the prebuilt fixture from `docs/evidence/jcode-worker-70b38ad08.json`:

```sh
JCODE_SMOKE_NODE=1 JCODE_PREBUILT="$PWD/target/hook-final-70b38ad08/jcode" \
  RUSTC_QEMU_RUN_DIR="$(mktemp -d)" ./scripts/run-qemu-rustc.sh
```

The host and staged Node executable both had SHA-256
`35099f353b033eb13ccd2bdb0d55a7cc1a30ee5df45c98a4a4042370c36b73b6`.
The passing serial log had SHA-256 `fa03338dfa6679ec998c779ba75ba1f5964d9f991535f66b43da809a0bcfcf44`.

**Default-JIT diagnosis (this Node build only).** The failed serial log in
`target/node-accept-0537/qemu-rustc.serial.log` has SHA-256
`23fa909fba0d65ea3d8cb204130e87ba203515eef84716bd3911a5a4b3222cf6`.
It records a native stack, not a syscall trace. In the matching ELF, caller
return offset `0x165ef98` identifies the code-body permission call, after the
chunk header and guard calls succeeded. Its candidate permissions are RW and
RWX. At `0xb7097c`, `OS::SetPermissions` calls libc `mprotect` with the translated
mask (3 or 7). Return PC `0xb709d8` identifies the fatal branch for an errno
*other than* ENOMEM. For this aligned chunk and valid mask, the kernel's only
non-ENOMEM failure is EACCES for simultaneous write and execute. This identifies
`mprotect(..., PROT_READ | PROT_WRITE | PROT_EXEC)` (x86-64 syscall 10), not
an RX-only transition or a shortage of frames. Keep W^X enforced. Launch this
Node binary as `/bin/node --jitless script.js`, including for Node-based worker
commands. This does not establish compatibility for workloads requiring JIT.
