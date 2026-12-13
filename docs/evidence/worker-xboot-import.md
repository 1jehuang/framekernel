# Warm worker cross-boot gate: owner continuation on restored internal pipes

## Local 1 GiB workspace gate

At `9c1497d9`, six scaled boots passed with VT-d and interrupt remapping.
Fetching the pinned base took 0.928 s of 4.453 s staging. From replacement
userspace readiness to validated RPC 2 took 4.780 s, including verification
of 1,072,693,248 base bytes and 1,048,576 snapshot bytes. Restored worker
3000 matched the original. Wrong key, runtime-visible key, peer principal
and modified dispatcher all refused import. The DMA ledger was 50/4096 on
each boot. Snapshot SHA-256:
`7dfd5dd51208f59d0adb55339f05a9e54dcf0d7bef56b9a84dbde0c4cf36ea59`.

Set `XBOOT_SCALE=1` when invoking `scripts/run-qemu-worker-xboot.sh` with
`WORKER_ROOT`, `OWNER_EFI` and `PEER_EFI`. Use matching QEMU-only EFI images
built with `RK_REQUIRE_IOMMU=1` and features `jcode-workload,xboot-principal`
(owner) or `jcode-workload,xboot-peer` (peer). The workload feature raises
the root tar sector ceiling from 2,000,000 to 8,388,608 sectors. The smaller
cold-test images cannot mount the scaled archive. Each scaled guest uses
16 GiB, one vCPU, restricted QEMU networking, e1000e and NVMe behind VT-d.
Each boot must report interrupt remapping and translation on the same unit,
separate device domains, a blocked NVMe probe, and a bounded DMA ledger.
This is a local recovery test without a tenant memory quota. It does not
replace the quota-protected service test or a physical host-loss experiment.

From a clean checkout with `WORKER_ROOT` exported as an absolute path:

```bash
set -euo pipefail
export RK_REQUIRE_IOMMU=1
scripts/build-usertests.sh
pair=$(mktemp -d "$PWD/target/worker-pair.XXXXXXXX")
for role in principal peer; do
  rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi \
    --features "jcode-workload,xboot-$role"
  cp target/x86_64-unknown-uefi/release/boot-uefi.efi "$pair/$role.efi"
  cp target/x86_64-unknown-uefi/release/boot_uefi.pdb "$pair/$role.pdb"
  scripts/verify-entry-asm.py --with-usercopy "$pair/$role.efi" "$pair/$role.pdb"
done
XBOOT_SCALE=1 OWNER_EFI="$pair/principal.efi" PEER_EFI="$pair/peer.efi" \
  scripts/run-qemu-worker-xboot.sh
```

The producer host seeds 1,023 files of 1 MiB into its immutable base.
For the scaled run, the harness pins the SHA-256 of the exact producer boot tar
and publishes it to the trusted, fsync-backed local filesystem store. Replacement
media starts in a newly created directory with no root, tar, or disk. Staging
fetches the pinned object, verifies every byte before exposing the archive,
extracts it, and adds the separately retrieved sealed snapshot. It never copies
the producer tree or retries from a local base cache. A missing or corrupt
base stops staging before receiver launch. Extraction preserves producer modes
under the harness's restrictive umask. Before adding the snapshot, the harness
re-archives the extracted tree and requires an exact match to the pin.

The producer creates and closes one further 1 MiB file before the
worker's first RPC and FREEZE. Before IMPORT the receiver requires that file
to be absent. After THAW the restored controller checks every 64-bit word
of every file against its position-dependent expected value, plus exact EOF
on each file. Only then does it request and validate RPC 2 on the worker's
restored internal pipes. The original worker is already reaped.

`elapsed_ns` measures host-monotonic serial arrival from receiver userspace
entry (before opening the snapshot) through the checked RPC 2 reply. The
gate rejects samples over 120 seconds. Staging the immutable base, booting
the receiver, and staging the exported image are outside that interval.
The prior rejection controls still apply. `base_fetch_ns` measures the verified
archive fetch and `staging_ns` includes that fetch, extraction, snapshot staging
and receiver media preparation through the point just before QEMU launch.
Neither is part of `elapsed_ns`. This is one physical host with a local store
and possible warm Linux page cache, not a remote transfer, physical host loss,
external client reconnection or Nitro qualification.

### Observed unstaged recovery

`target/worker-xboot.HxO0beuN`, run on local CPU 1 with the same EFI hashes
as the earlier scaled run below. All six boots passed. The replacement fetched
and verified a **1,366,681,600-byte** base archive in **806,635,092 ns**.
Total staging, including that fetch, took **3,044,972,604 ns**. After guest
userspace readiness, full verification of 1,023 MiB of base workspace and
1 MiB of snapshot-only workspace followed by RPC 2 took **3,383,964,267 ns**.
These are single observations, not percentiles or a physical-loss result.

| Artifact | SHA-256 |
|---|---|
| Pinned base | `eee13a265f0aef082dc78518756e79e1a42dbc15548fa0629b7b825e528e44a7` |
| Sealed snapshot (18,543,944 bytes) | `151d80005f87217b88b09fb95e2e91a09d4b3a9b1e17bf00bfdcfaae11a76fe5` |
| Producer serial | `6a6c2e5356c576d71feebe41ebef25f475d1cded3848eea8891464fe225172b3` |
| Owner serial | `3f5a05cd972386577cb217dfdb4f73efc6ed0f68f3afdb5b937b833aa203da3c` |

### Storage refusal controls

On `worker-xboot.Mzec6kUl`'s 1,366,681,600-byte archive, `read-digest`
refused both an absent object and a copy with just its last byte flipped.
Neither left a receiver archive or temporary file. The offline store test also
checks that an available but different valid head is never used as a fallback.
During development, `worker-xboot.DTsDUFDF` reached guest IMPORT with identical
base file payloads but changed file permissions. IMPORT returned `EINVAL` and
no RPC or timing receipt was produced. The re-archive check now detects such
staging changes before boot.

### Earlier preseeded run

`target/worker-xboot.Bc11PHFc`, kernel source `ba9cc973`, harness
`c449549`: all six boots exited successfully. The fresh owner imported
handle 1, compared **1,072,693,248 preseeded bytes plus 1,048,576
snapshot-only bytes**, and validated RPC 2 after **4,998,539,599 ns**
(one observation). Wrong key, runtime-visible key, peer principal and
stale base each refused the intact image with `EINVAL` and zero handles.
Every receiver also rejected the truncated export before intact import.

| Artifact | SHA-256 |
|---|---|
| Published export (18,543,944 bytes) | `94389ffde354497698a203784944be725c911cf8a2b13b2ce963f5928b9b736a` |
| Producer serial | `641b1fbe6e6138c163f9129b2020d059ba517534a8bcefecaa67f39b63870a29` |
| Owner serial | `5bf6f0780ababe5148dc94e427ca17073708aed0d162c9202b17c49c92711fad` |
| Owner EFI | `ee0e24dce7ebb4eb4e23987e49c9dc2b4ea8033ddb3ad2a2de0392f6ffa05395` |
| Peer EFI | `136dc77d9b9f527ea3c45d7136ab04acea06eacb7d2d368a29762d1e7df93a5b` |

## Corrected fixture

`57430a9` replaced `/bin/snap_xboot` with a different executable after export.
The portable VFS authenticates **all** source base entries, not just mapped
executables. An import may project away extra destination files such as
`/xboot/in.img`, but it cannot replace a source base file. The corrected
fixture stages both programs before boot and never replaces the dispatcher.
When the transfer file exists, the dispatcher execs only the receiver. A
receiver exec failure exits rather than falling back to the producer.

With the original owner EFI and original worker binary, local run
`target/worker-xboot.qNXwJnV5/owner_pinned.log` reports import handle 1,
controller 120 resuming with snapshot return 0, RPC 2 OK and restored worker
3000. Sealed artifact SHA-256: `4093d9ab61a8bfb940de5c537368ace3a35c6257bb5cd3b5e8468e499fe73501`.
No change to kernel authentication, workspace validation, or thread identities.

Repeat: `target/worker-xboot.p3SqAmhp`, six local QEMU boots, one vCPU, no
NIC, fresh NVMe and VARS on each boot. Run `taskset -c 1
scripts/run-qemu-worker-xboot.sh` with the three inputs below (use an allowed
CPU on other hosts). The same **17,452,033** sealed bytes, SHA-256
`978a3ac9361d49cb2e4cb4449b6fe613c703bf936309a5b88429227aa9ae1beb`,
passed these checks:

| Boot | Observed result |
|---|---|
| Producer | RPC 1, FREEZE handle 1, original worker 3000 reaped. After DROP, local IMPORT returned handle 2, then dropped without THAW. |
| Fresh owner | Truncation refused. Intact IMPORT returned handle 1. Restored controller 120 completed RPC 2 with worker 3000 and exited successfully. |
| Wrong key, runtime-visible key, wrong principal | Independently refused intact import with `EINVAL`, zero handles in each receiver. |
| Stale base, correct owner/key | Appending one byte to `/bin/snap_xboot` left dispatch executable but refused IMPORT with `EINVAL` and zero handles. |

Producer serial SHA-256: `4b14d4d8510cb9492cf133811968ea21574ae7f9bcd4ec4840edc364b8276567`.
Receiver serial SHA-256: `037d619592cf7d6ab2a7a62c5403608bd8cba4278013e4bc646568550dad3bd5`.
The original three authorization controls also passed against the first
successful owner's artifact. No external client, network or hardware acceptance.

## Original refusal (retained as baseline)

Local QEMU/KVM, one vCPU, 8 GiB, no NIC, fresh firmware VARS and a fresh
NVMe filesystem per boot. Kernel revision `ba9cc97339f5f40e47af4c4569b7eb29bf74b584`.
The owner EFI and worker are from the passing same-boot portable-worker
fixture. The peer EFI was built from that same revision with `xboot-peer`.

Run `scripts/run-qemu-worker-xboot.sh` with `OWNER_EFI`, `PEER_EFI` and
`WORKER_ROOT` (the staged root from `run-qemu-live-worker.sh`). The producer
starts a real `jcode server exec-worker`, checks the exact first read reply,
freezes the controller and worker and reaps the original worker. After EXPORT
and DROP, the producer emits the sealed bytes and exits. Only after QEMU exits
with status 33 does the host publish to `xboot_store.py`, read back the object,
and check the bytes in the receiver's tar against the exported SHA-256.
The receiver has no launch code. The frozen controller executable remains
at its original path with its original contents. The acceptance criterion is
RPC 2 on the restored internal pipes, not merely a successful IMPORT.

**Observed first blocker:** run `target/worker-xboot.5jldCD6R`. Producer
controller 120 completed RPC 1, froze handle 1 and reaped worker 3000.
Export size **17,452,011 bytes**, SHA-256
`010840e3b1359249119a74f0ad58d358aab2284cf6553a5bc768356407edd84d`.
The fresh owner selected the firmware host key and refused the truncated
image without publishing a handle. IMPORT of the intact bytes then returned
`handle=-1 errno=22` (`EINVAL`). No THAW occurred and no RPC 2 was observed.
The later diagnostic errno 2 came from looking up the absent rejection flag,
not from IMPORT. The failing internal validation step is not established.

Against that same object, independent fresh wrong-key, runtime-visible-key
and peer-principal boots each returned `EINVAL` and verified zero published
handles. These are refusal observations, not evidence that a valid owner import
works or that the failing internal step is the principal check.

| Artifact | SHA-256 |
|---|---|
| Worker | `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797` |
| Owner EFI | `dc64f0f9aa1d8858480b31bfba4e72e60840473208eef3e8829d8362b94207a9` |
| Peer EFI | `d3bc79dc1c33bb2e54588b3709445cd9b0bd7636b0a880c3d342952d9fc89483` |
| Producer serial | `5279d3b19067b99bf8afbdfb1eb26645ef097482cb13ae509fcb18b2ef981fba` |
| Owner receiver serial | `8fa20a64601400b507af806dd0e46411b3149825eceb1944fd884d7cfe1aba68` |

No kernel, authorization or hardware policy change. No hardware acceptance claim.

### Recovery after a workspace head change

In the local scaled replay `worker-xboot.uXGoDpyx`, the producer acknowledged
`022255c6d5cbcaac4cb2ff56870501f2e9945794a486776f663710b34969f9d0`.
Before staging, a conditional publish advanced the same head to a non-image
sentinel. A separate read by workspace name returned that sentinel. The
receiver fetched the acknowledged digest instead, verified the 1 GiB workspace,
and answered RPC 2 in 4.432 s from receiver entry (3.589 s staging separately).
Wrong key, runtime key, peer principal, and stale base were each rejected.
Receiver serial SHA-256: `773fa0370db1d52998ad1353eb761b617ede88510e0fc925c227123fbae1859c`.
This checks two ordered publications and fresh local guests, not cross-host
replication, concurrent writer schedules, or physical power loss.

### Linked usercopy and entry checks for the head-change replay

Verifier revision `347406c` checked both EFI images used in `worker-xboot.uXGoDpyx`.
These are artifact identities, not inferred kernel source revisions:

| Role | EFI SHA-256 | Matching PDB SHA-256 |
| --- | --- | --- |
| Owner | `ee0e24dce7ebb4eb4e23987e49c9dc2b4ea8033ddb3ad2a2de0392f6ffa05395` | `72a29f57abb1a7776ace119119324e7dee7dd62bb70930b9a28a358f1efdaf97` |
| Peer | `136dc77d9b9f527ea3c45d7136ab04acea06eacb7d2d368a29762d1e7df93a5b` | `c1bb4d8c2e7afdf9231415a38700afe8f49f167e8bf443ae294dc7cc4372385e` |

For each pair, `python3 scripts/verify-entry-asm.py --with-usercopy EFI PDB`
checked 39 entry contracts across 665 modeled paths, both usercopy sites, the
`EFAULT` continuation, and nine direct call windows. For each pair,
`python3 scripts/test-entry-usercopy-compose.py EFI PDB` rejected redirecting
all nine windows to a different protection flag. Pairing the owner EFI with
the peer PDB was rejected for a GUID mismatch. These binary checks do not
cover every interrupt interleaving or prove physical CPU behavior.
