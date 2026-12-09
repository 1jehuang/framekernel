# Warm worker portable export, local QEMU

An authorized controller froze its tree after the real `jcode server exec-worker`
returned the exact expected read RPC response. After reaping the original worker,
`RK_EXPORT` returned `-1`, `errno=22` (`EINVAL`) with a 256 MiB destination.
No sealed image or byte count was returned, so import was not attempted. This
is not evidence for cold restore, external transport rebinding, or hardware.
The errno alone does not identify which portable encoder check failed.

Clean EFI source: `a8418f1bb89712a7201c498627f3907837610782` (`xboot-principal`).
Local QEMU/KVM, one vCPU, 8 GiB, no NIC, 240 s deadline, 90 s stall guard.
Only the test firmware copy receives the synthetic boot-services-only key.

```
worker sha256 d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797
EFI    sha256 77b9862d9b015a3e6fce7b3151224e8fa21fb34514b57cb012faf33204369e5e
rootfs sha256 9e34a1f4685d4ee210e8c0a2d443f270ee6a8b3724cdad390b467e557612c125
[rust-kernel] snapshot host key: Firmware
LIVE-RPC controller=120 id=1 ok
LIVE-FREEZE controller=120 snapshot=1
LIVE-REAP original=3000
PORTABLE-EXPORT errno=22
PORTABLE-PASS
[rust-kernel] snap_xboot ok
```

Reproduce from a revision containing the fixture:

```sh
LIVE_TRANSPORT=portable PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh HEAD
```

On future export success the fixture reports the returned sealed byte count and
imports exactly that many bytes on the same boot, checking and dropping the new
handle. It does not thaw or claim cross-boot compatibility.

### First rejection isolated at `31a8edb`

A private diagnostic EFI built from a `git archive` of `31a8edb` split the
combined `Epoll`/`SignalFd` rejection in `image_io::fds_blob` into two arms,
printing `EXPORT-R01` for epoll or `EXPORT-R02` for signalfd immediately before
returning the original `-EINVAL`. A workspace encode error would print
`EXPORT-R03`. No descriptor numbers, paths, keys, or object contents were logged.
The unchanged local portable fixture completed the read RPC, freeze and reap,
then emitted `EXPORT-R01`, `PORTABLE-EXPORT errno=22`, `PORTABLE-PASS` and
`snap_xboot ok` in order. Diagnostic EFI SHA-256:
`d1a29b55f3ec03451eb269a8799ec82baf9508aa58e4338bf0dd57c18a40553b`.
The worker hash matched the baseline above and the controller binary matched
byte-for-byte (SHA-256 `09caa6e3e7060cf50561e15c2a2e548537204b030a174ddea91b2a32553b9389`).

The first failure is therefore an unsupported epoll descriptor during FD-table
encoding. The portable format has no epoll object or interest-list record.
Dropping the descriptor or restoring it empty would not preserve semantics.
No production change was made. The run does not establish whether later
objects would also be rejected, and it did not produce an importable image.
