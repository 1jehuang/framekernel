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

### Quiescent eventfd subset (`ede2250`)

The unchanged pinned-worker fixture reached RPC, freeze and reap on local KVM,
then export returned `EINVAL`. No sealed bytes were returned and import was not
attempted. The strict host checker exited 1, as intended. Serial SHA-256:
`c1a2c529aa891a0a534cb338bb5568cc32dde42eaf0e0e9d9cf812d62b345fb9`.
EFI SHA-256: `25a59eed6aecc4ff9944d1771a1fa485ff6436db64fadcd8f301fec80bcb1c50`.
An initial run stalled before the kernel banner; these results are from the
retry with the same EFI and worker.

A private diagnostic EFI (`a930b39788dcc9956d6e7720139920514b139c97e636da76a88567643c87e2b7`)
reported an eventfd registration with mask `0x80002001`, a nonzero counter,
nonzero retained edge history and matching target identity immediately before
refusal. The fixture therefore lies outside the quiescent subset even if the
mask were widened. Neither pending state nor registrations were dropped.

### Eventfd readiness history (`e81e008`)

The unchanged pinned worker answered RPC id 1, froze, and was reaped. A clean
local KVM run still returned `PORTABLE-EXPORT errno=22`, with no sealed bytes
and no import. The strict host checker exited 1. The guest's `PORTABLE-PASS`
means that its probe completed, not that recovery succeeded.

```
worker sha256 d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797
EFI    sha256 8bbd3f25afbae10fb403949ec2b866fc503935a830c39b4da7299f1f56828d2d
serial sha256 588e523653bbde17057969dcc46573aba0fe9c4308b0c464d8deb576f6693ebf
```

Host roundtrip tests exercise the worker's exact `0x80002001` eventfd mask
with an initial pending edge, an already reported edge and a counter that has
grown since the last report. They compare deliveries with the original and
check drain/rearm. This is not a worker restore or a hardware result.

A private type-only diagnostic build accepted the eventfd interest, then saw
`FdEntry::Local` with the same mask `0x80002001` immediately before the
unchanged non-eventfd refusal. This identifies the next blocker as a watched
local socket, not its peer topology or whether it can be safely restored.
Diagnostic EFI SHA-256: `51387031a430610626441f875029c5b7a338b6fdfe1d67a50431e9a7b4b1d31a`.
Serial SHA-256: `84cc507a239b28e4c7c8205e39e45457ed0daf049e07d434611af3b514c6977c`.

### Watched local endpoint (`9ba624e`, private diagnostics)

The same pinned worker completed its read RPC in bounded local KVM. Before
freeze detached sockets, aggregate flags `0x10c3` indicated a watched stream
with no Unix name/listener metadata, a live peer inbox in the captured tree,
and an alias. No watched-end packet, rights or shutdown flag was observed.
After detachment the exporter still saw an alias and same-table peer. These
flags do not prove that there are no references outside the captured tree.
No addresses, names, packet contents or descriptor numbers were logged by the
classification. Diagnostic EFI SHA-256:
`9cefdcd9b10880f8d105cbe5169748a266dce19f01acc3b28e07f61521da0214`.
Serial SHA-256: `696567c38501c99242faf584b61230d45a9d8c4aa0564da8228210c84af7b241`.

The frozen graph is insufficient for faithful reconstruction: registrations
retain no local open-description identity, and detachment copies inboxes but
allocates new per-slot links, nonblocking state and independent, clear EOF
flags. The paired shutdown flags and alias sharing cannot be recovered by
accepting the descriptor number as an object ID. Export remained `EINVAL`;
the strict checker rejected the run. No import, thaw or hardware claim.

### First sealed image from the unchanged warm worker (`e22d990`)

The clean local KVM run completed the read RPC, freeze, and original-worker reap.
`RK_EXPORT` returned **18,214,353 sealed bytes**. Importing exactly those bytes
on the same boot returned `EINVAL` with no handle. The strict fixture failed.
This proves export, not worker restore or thaw. No paid hardware was used.

```text
worker SHA-256     d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797
controller SHA-256 09caa6e3e7060cf50561e15c2a2e548537204b030a174ddea91b2a32553b9389
clean EFI SHA-256  0767413caf3700a9a466f00d7fe5fbb1c6c9c489b8ed7d94300469482f43737d
serial SHA-256     c356a7beaf2fc9f404c67706125d19018a1b06a71bf6b59c0732677d9395caab
```

All 419 hosted kernel tests passed, including a private-pair image roundtrip
and negative external-alias and reused-slot cases. The local `image_parse`
Verus root passed (38 verified) along with its mutation controls.

A private diagnostic EFI repeated the same export and failed the same strict
import. Both FD tables passed, including the watched pair. The root thread
blob passed. The worker thread blob was the first rejection: a sibling was
active and the leader had a saved record. `apply_threads` had already seeded
its reconstruction table with the leader, so the duplicate-TID check rejected
that first saved leader record. The diagnostics logged predicate labels, not
registers, descriptor contents or addresses. Diagnostic EFI SHA-256:
`64e6eb155b5788c74bf1330a1425215e04f4d4897cfadf0140c0da6e4f61c79b`.
Serial SHA-256: `7dcc63314feef3635fbd95db61aee5ef474a981e6b57fd0a6d84508740dfe45f`.

### Imported worker answers a fresh read (`ba9cc97`)

The strict same-boot fixture reaped the original worker, imported all
18,214,353 sealed bytes as handle 2, dropped source handle 1 and thawed only
handle 2. The restored controller sent read request 2 over its tree-internal
pipes and compared the entire response, including the request ID and file
contents. Both restored processes exited successfully. The checker passed.

```text
PORTABLE-IMPORT handle=2 errno=0
PORTABLE-DROP source=1 thaw_handle=2
LIVE-FREEZE controller=120 snapshot=0
LIVE-RPC controller=120 id=2 ok
LIVE-RESTORED worker=3000 original=3000
PORTABLE-PASS
[rust-kernel] snap_xboot ok
```

Clean revision build, pinned worker as above, bounded local QEMU/KVM, no NIC.
EFI SHA-256: `dc64f0f9aa1d8858480b31bfba4e72e60840473208eef3e8829d8362b94207a9`.
Serial SHA-256: `fc95c5a642a881f26608864d2ce17ed34ba9085f09adbcb5d5669ad3bccc0274`.
This does not establish cross-boot restore, external client continuity or
bare-metal behavior. No kernel authorization or disconnection policy changed.
