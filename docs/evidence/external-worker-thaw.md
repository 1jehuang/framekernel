# External exec-worker stdio on local thaw

**Result: safe disconnection, not reconnection.** In local single-vCPU KVM/QEMU, the guest client stayed outside the frozen supervisor/worker subtree and kept both ends of its original connection open. After one exact successful `read` RPC, the supervisor froze and thawed its subtree without killing the original worker. In the restored supervisor, aliases of worker stdin and stdout returned EOF and `EPIPE`, respectively. Its restored `jcode server exec-worker` exited with status 0. Only then was the client released to send RPC 2, which received its exact expected result from the still-live original worker. No kernel change or external descriptor transfer was needed.

**Plain THAW limitation:** THAW accepts a snapshot ID, not new stdio endpoints. The worker consumes EOF and exits. An outside client cannot resume its existing worker session through the old pipe. The separate opt-in operation below establishes a new connection instead. This guest process is outside the tree, not a host/network client. This is not Nitro or durable export/import evidence.

Use the EFI build procedure in [the internal fixture evidence](live-worker-thaw-ee006ab.md), then run:

```sh
LIVE_TRANSPORT=external PEER_EFI="$EFI" PEER_WORKER_BIN="$WORKER" scripts/run-qemu-live-worker.sh
```

The runner checks debug-exit and an exact ordered transcript. Leaving `LIVE_TRANSPORT` unset still runs the original internal-pipe fixture.

```text
EXT-RPC-1
EXT-THAW-EOF-EPIPE
EXT-RESTORED-WORKER-EXIT-0
EXT-RPC-2
EXT-PASS
```

Observed SHA-256 digests (2026-12-09 UTC):

| Input or output | SHA-256 |
|---|---|
| EFI artifact | `1b92a0daf06c24e2b3320968de5eb7f29f3612128456da32011e34692f24c53a` |
| Jcode executable | `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797` |
| Fixture root tar | `be3767d776a76f74971097dbf708484f98665ad730eaffbb1bea39e61f73476d` |
| Full serial log | `dce78b27f4bffaa0844204d1831c8ae20f7edddcd482e10de9f835a2775b622b` |

## Opt-in fresh pipes after original reap

On local single-vCPU QEMU/KVM at `5c390feb7e009e966b15688013a7c41ac0bf7eb2`, the original controller sent request 1, froze its tree, killed and reaped its `jcode server exec-worker`, and created two anonymous pipes. As an outside client of the **restored** tree it sent request 2 on the new transport, checked the entire JSON response, closed the request pipe, observed EOF and reaped the restored supervisor with status 0. The supervisor clone never receives the client ends of the new pipes.

`ioctl(snapshot_fd, 0x524b000a, &request)` takes `{u64 id; u32 input_read_fd; u32 output_write_fd;}`. The existing live snapshot owner/epoch check runs before descriptor resolution. The tree must contain exactly one frozen descendant with pipe stdin and stdout. Both descriptors must be valid caller-held ends, in the indicated directions, of distinct pipes created after freeze. The kernel replaces only that child's fd 0 and 1, after ordinary descriptor isolation, before publication. No path lookup selects the worker or transport. Imported snapshots cannot use this operation. Preexisting aliases and epoll registrations do not get rebound.

The guest checks `EPERM` for a fork child holding the same control and pipe descriptors, `EBADF` for a bad second fd, `EINVAL` for a pre-freeze pipe, and no waitable child after failed calls. The plain `LIVE_TRANSPORT=external` disconnection fixture also passed on this EFI. This is not evidence for a host/network client, SMP, Nitro, or cross-root/durable transport.

```sh
LIVE_TRANSPORT=rebind PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh 5c390fe
```

| SHA-256 | Artifact |
|---|---|
| `e00a9e495fdb5eebc4aeb2af76902f9ae42f2255bbb2262eed1d89209043bb9e` | EFI |
| `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797` | Worker |
| `0e8b86562d2f408b6a30c4fedcc0971b76a7a7bc92dc276051c62371198792c9` | Fresh-pipe guest tar |
| `ecd7dfc94e62cac6afe10ab2f175b328063b14cb80520a56464438907f3c2574` | Fresh-pipe serial |
| `ef7f5eddb31d1c38682155e50c26383df6ce1e1d38940645c3187b21c70e202d` | Plain THAW serial |

**Two-vCPU replay:** `LIVE_SMP=2 LIVE_TRANSPORT=rebind PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh f0aec85` also passed, using the tracked source and newly built EFI. Serial SHA-256: `a5723a13501cfd78bc9881b9a5f87b1f208a9672bc5e2805e23e83fa504c0292`. The client was outside the restored tree but inside the same guest and scheduler root. This is not a network reconnection, cross-root grant, or hardware recovery test.

## Private host client after same-root rebind

Local KVM passed at `ae2c405ed4242d30979630c33477069fc0160a0a` on one and two vCPUs. The original guest supervisor sent the initial request, killed and reaped the original worker, checked rejected delegations, then used the owner-only rebind ioctl. Only afterward did it connect to the fixed guest endpoint and signal readiness. The host sampled four independent random positive RPC IDs (about 124 bits combined). The supervisor issued four fixed `read /workspace/peer.txt` requests over the new pipes and forwarded the worker's raw reply lines. The host validated each complete result, not just the nonce or a console success marker. Combining the first run's host receipt with the second run's serial transcript failed the lifecycle check.

| vCPUs | Verified host challenge IDs | Host receipt SHA-256 | Serial SHA-256 |
|---|---|---|---|
| 1 | `1322554039 2061994957 838188443 590007720` | `1a81da31d6f2f569718af0d85bc0dee6902d00e70d79b585f0aa3cd5ced6263a` | `edeeeb716825691e57ffe36098ecf926dbaff4ef1bd92ee8f35a842bdbbb0ac6` |
| 2 | `894013956 1631058545 1459796746 921339144` | `7689239b27fe74261f9cc4c030b62306e9cfadc9133382fbddd7301d85c038af` | `07cf98460004a54eac9d0dfb4e2cefce196a558ac23a923d2906c12cdf5368cf` |

The prebuilt worker SHA-256 was `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`, and EFI SHA-256 was `46ad16515e81e575a51ea0332346f35b88578117b988b99f535c2840a287cc65`. Replay from a checkout with KVM, OVMF and QEMU:

```sh
python3 scripts/test-live-worker-host.py
LIVE_SMP=2 LIVE_TRANSPORT=host PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh HEAD
```

**Trust boundary:** QEMU connects to a Unix socket in a per-run mode-0700 host directory. Restricted slirp has one guestfwd rule; the opt-in EFI grants only TCP `10.0.2.100:18081` to the fixture. There is no host TCP listener, management command protocol, guest credential or public bind. Other transport modes still disable networking. The nonce rejects stale responses; it is not a credential or cryptographic proof of worker identity. The host trusts its QEMU process and the guest relay. Snapshot authority belongs to the guest supervisor, not the host client. This does not authenticate a remote control plane, restore a network connection, establish cross-root authority, or verify Nitro hardware.

## Quota and VT-d replay

The same command above at `45154e36be52ba9272557093a666bb3bcc24319e` booted the same host-probe EFI twice. Missing `RkMemMax` stopped handoff with QEMU status 35. With a 512 MiB launch ceiling (131072 frames), two vCPUs, VT-d translation and interrupt remapping enabled, the host verified restored RPC IDs `524184179 1874396432 477387019 1449150324`. This tests the launch configuration, not conservation of every charge across restore. The host probe requires a provisioned limit. Other builds can still omit it. The hardware and authentication limitations above still apply.

SHA-256 of the local replay inputs and receipts:

```text
76d526c1624ec508acac9824168123d3d937529facf176b5302e7f84dd2a0524  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
c07d2c4d47a58a0064c1666578b1e83b6460e4210ddcc86cd3f8529a14811a55  missing-quota.log
3c9beb6ca096b42a8112db7576c0996d71d72df85f0871bf3a72fa1b3d4ce6a5  host.log
bffdfe4fbdaf27b3950fb23ac426a88c8f73ba5ef8c26661967b5e209b1dcf1a  serial.log
```

## Post-thaw memory pressure

At `650d00c7f46c82eacce6bb8474ed200ef3642e85`, the two-vCPU host gate also checks the restored controller after worker exit. After four host replies (`536313949 1887571977 2085737540 1772556034`), it wrote `max` to its own cgroup limit and forked a child that attempted to dirty 520 MiB. With the 512 MiB firmware ceiling the kernel recorded a memcg OOM, the controller reaped the child with SIGKILL and successfully dirtied and read back 16 MiB. The checker requires these receipts in order before `REBIND-PASS`.

A separate development control with the launch ceiling doubled to 1 GiB reached all four RPCs but failed the expected-kill assertion and triggered the fixture's nonzero-status panic. The positive test checks continued enforcement in a restored descendant, not the exact accounting of shared pages or reclamation of every charge.

```text
bced1276f593b01569ca9c2fbd43fbdd42fa1d5ca23e706aa2b5b6e43222b4d2  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
e76fd4a83c9939e2cf6c2dd24e678a2a0a3c91f6c9761722650cbb5848a6257d  host.log
78b10bb7725110b0cc50f5a9579ea2d74d5b26c2f2ff7d645455a0a68562b536  serial.log
```

## Six tools after same-host thaw

At `a49b3170c78c9aecb938dfb5aa491f25ceca06c7` the two-vCPU host replay passed four fresh reads (`1885679587 1528783396 1252717461 90148167`) and then six sequential operations on that same restored worker. `write` created a file containing the first challenge, `edit` replaced its prefix and `read` verified the edited line. `apply_patch` created a second file, `agentgrep` located its marker and `bash` read both files and printed their combined contents. The fixture supplies the commands and paths, not the host client. The host checks every parsed result against `scripts/live-worker-tools.json` with the challenge substituted, including diffs, metadata, errors and IDs. It also requires EOF. Changes to the worker output format require reviewing the fixture.

The missing-quota refusal, VT-d translation and interrupt remapping, 512 MiB ceiling, and restored controller OOM/reuse checks still apply. This is not parallel-call, cancellation, cross-host, or Nitro evidence.

```text
a42bdc120f79920566b0ebb21eadd613fc262d8b19b8be5f116e7c6f506e8f03  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
1e510383dd40756fdecc7eb8e96ee11e040c2050df131846e8a0e89446554cc0  root.tar
a068eef1a8b1619181bdf8c1786bdddf30dd92ab50e49321464626626534b62f  host.log
79632eca956e372dbb281652e960c8ae20e9e761ebe7d30edaee0247e1bdfaed  serial.log
```

## Batched calls and cancellation after thaw

Clean revision `0fc1789c66ee25e1deeca3ccbe18230876b4c456` passed the two-vCPU KVM host replay. After challenges 1082292008, 1442379877, 1285511779 and 377519178 and the six tools, the host issued 16 distinct reads before collecting replies. The checker matches IDs and contents independently of reply order. This tests outstanding calls, not simultaneous CPU execution.

A read while the hook was live identified shell 3031 and child 3032. After cancellation the session root reaped the exact adopted child with SIGKILL status 9. Both PIDs disappeared, the follow-up succeeded and the restored quota test reclaimed and reused memory. This is not a latency bound, public API test or Nitro result.

```text
27c65a71c3d8f86a60c55e6addf063038abcedc2b8e1b42c5f18105a5afb66eb  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
9ae330f1b8ca438a3038123a9e5c894a5dc75fb3a0b119f7e715b29db786e7c0  root.tar
b4f454df1263a76b301ba35d534f9dd4f09b473d743943e3b76e5e8ddfbc2ef9  host.log
54e1316d2c9b8b1d010e6cd89cf2638252c5117955ccc46cdca126f6e36c1655  serial.log
```

## Stdio MCP through the restored bash tool

Clean revision `161a3f07217c6775915cd1f98773b7e264a52a31` passed on two local KVM vCPUs with `LIVE_TRANSPORT=host`. The restored worker read the freshly edited workspace file, then passed its value to a Bash coprocess fixture. The fixture checked initialize, initialized notification, tools/call, reply, EOF in both directions and child exit. The host required the exact echo response for `edited-995897574` and the subsequent batch, cancellation and quota checks. This covers a fixed stdio exchange, not native MCP registry integration, arbitrary servers or preservation of an already running MCP across freeze.

```text
77677290f6fa5b31564a72c904c022a663da114203b0baa995a5688be3b65710  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
4f75e12d49ba6b61d98740e7dc7d4091ef3a28c33434c0992cbefcbcd693f075  root.tar
856dbb6997aba30cfe86d51b899168f0337fe32f318ee34b71db56dd51af7bde  host.log
5d52ed87bd141e4ca6e000fecb9d10a291a4b72e8c3ef348fec457849f706023  serial.log
```

## Restored workspace CLI round trip

Clean revision `0bac6138faf5f35ff8b321f739966e05607c70ed` passed on two local KVM vCPUs with `LIVE_TRANSPORT=host`. After the stdio probe, a seventh call used Bash to launch Python in isolated mode, uppercase the edited workspace file, initialize a Git repository, stage the derived file, and read back its index entry. Node with JIT disabled asynchronously read the source and index copy and compared them. The host required `cli-roundtrip:EDITED-1775550574` before the batch, cancellation and memory pressure checks. This tests the staged interpreter subset and local Git index, not packages, remote Git authentication, JIT execution or a long-running build.

```text
bd472d809776c2b6472bb83e0baf21ce9d85a7ae09069b7d680920ee8edc2360  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
c14c8f498f3be96f076ceb07d65dba584a86dca3c86b5dce65ed0f6cae73358d  root/bin/bash
022c1f8ad9730bcd06f9fd4426a627be1579f2173d8ea31c33e66a11d6faad60  root/bin/git
2f02aa4f93265e0ad19d8ffaaef9703d515921c14474a451b8e2d83c583ca233  root/bin/python3
35099f353b033eb13ccd2bdb0d55a7cc1a30ee5df45c98a4a4042370c36b73b6  root/bin/node
1d9d4b1e32ac5aaecfef2643c841100fe0848eeec9d47389b2f5a3d036cf8488  root.tar
7b0df2818a27ae93ed7a0140b36c0e4083af3e51b33b4891dbb5191adc90669c  host.log
10bbcae8f91cbc9fac1d7fb3978900d3a034206d34ead7879078aa381e097500  serial.log
```

## Live peer across group cancellation

Clean revision `300e05eb85e9cd113e560a838f9d67e2a92904a3` ran two hooks in the same restored worker on two local KVM vCPUs. The target waited for the peer PID file before reporting readiness. The supervisor required both target PIDs and the distinct peer PID to exist before cancellation. Only after both targets disappeared and the peer was still present did a follow-up hook create its release file. The host required both exact results, in either order, followed by EOF. The local timer starts before sending cancel and includes polling. One sample is not the required 100 independent Nitro observations or a cross-tenant result.

```text
hook pid=3049 kid=3051
adopted cancelled child status=9
cancel dispatch to reap ms=20 peer=3048
LIVE-CANCEL hook and child gone, peer completed
e617e49c0f24ae85af99008f877a78efd7777a0c9b7834901b85f3d70685db69  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
3300e3cff539963372d391edc5a6e466a78dc43c5bddc30b221b6c71db2de7a3  root.tar
ea50321e42af126930103b918336968bd1b2a4608c1431511a8c3f4a0405f8e7  host.log
e77cd4e2f38adca528438cd75b9f7569d891d1abee5c7981e184894017585593  serial.log
```

## Transferred endpoints after sender exit

Clean revision `e2ea99beae69fac380e0afe32d55bb3a8c3babd7` passed the two-vCPU protected host run. A separate task created two post-cut pipes and sent all four ends plus an inherited pre-cut writer over AF_UNIX in one SCM_RIGHTS message. The owner waited for sender exit before receiving. It rejected the stale alias with EINVAL, verified both new pipes remained usable, rebound the fresh pair, and completed the tools, peer cancellation and pressure checks. Two vCPUs do not guarantee that the guest scheduled the tasks on distinct CPUs.

```text
REBIND-REAP
REBIND-SCM-STALE-REFUSED
REBIND-REFUSED-PIPES-INTACT
REBIND-PASS
e91a957e10f447c177e6fbd0fa45de05f43d8d30b78d5a419b3f8752f1865453  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
b954bad66b5effd09dae9be4d8af5d61980afaf480a1e817ba9c43d1efd0f19b  root.tar
47ba6ea01069e90e44276600213b3d424de2b369cb1540ea2e23238143703412  host.log
95217ed3fe9a48d339e96ce30cf19c82e7be6150eb643a98d52417c672b33abc  serial.log
```

### Timeout after cancellation (05f9ad75)

Clean two-vCPU host transport replay. The original peer stayed alive through
both target exits. The second hook returned code 124, timed_out true and
`hook timed out after 1500ms` between 1500 ms inclusive and 5000 ms exclusive
on the guest clock. Both shell and child were gone before peer release.
Lean checks request-ID separation, not scheduler timing or orphan cleanup.

```text
adopted hook child status=9
cancel dispatch to reap ms=20 peer=3049
adopted hook child status=9
LIVE-TIMEOUT hook and child gone, peer alive
LIVE-CANCEL hook and child gone, peer completed
72c36a66d7ab558532e7c9f3d5e7088a19dd5345cc46775d3047330fb3cc63d3  esp/EFI/BOOT/BOOTX64.EFI
d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797  root/bin/jcode
f89bf123ec958176d0d993016dfd155538bfd384e13a2e53facadaeb6b641133  root.tar
8b8f430246752e9cfe3544b783d432203dadb2dbc6994ab22193a1a5e519d836  host.log
161ae8f6f190f8e76a289fcac51c5a6377554d21b75a82b65c16ea05fe019090  serial.log
```
