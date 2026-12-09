# Warm worker cross-boot gate: intact owner import refused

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
