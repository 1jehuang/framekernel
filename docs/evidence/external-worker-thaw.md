# External exec-worker stdio on local thaw

**Result: safe disconnection, not reconnection.** In local single-vCPU KVM/QEMU, the guest client stayed outside the frozen supervisor/worker subtree and kept both ends of its original connection open. After one exact successful `read` RPC, the supervisor froze and thawed its subtree without killing the original worker. In the restored supervisor, aliases of worker stdin and stdout returned EOF and `EPIPE`, respectively. Its restored `jcode server exec-worker` exited with status 0. Only then was the client released to send RPC 2, which received its exact expected result from the still-live original worker. No kernel change or external descriptor transfer was needed.

**Release blocker:** the snapshot API accepts a snapshot ID on THAW, not a new pair of authorized stdio endpoints. The worker consumes EOF and exits. An outside client cannot resume its existing worker session through the old pipe. To claim that feature, demonstrate a root-scoped, explicitly authorized fresh transport to the restored worker and a successful RPC after reaping the original. This guest process is outside the tree, not a host/network client. This is not Nitro or durable export/import evidence.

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
