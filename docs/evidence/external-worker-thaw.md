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
