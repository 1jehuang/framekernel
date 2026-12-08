# Strict worker cancellation replay, 2026-12-08

**PASS, local QEMU/KVM.** From 23:32:29 to 23:33:33 UTC, a fresh guest ran the strict prebuilt fixture from `docs/evidence/jcode-worker-70b38ad08.json`. The runner returned 0 (expected QEMU debug exit 33). In both cases, explicit cancellation and timeout, the overlapping peer hook on the same worker completed after the target process group was reaped.

Framekernel HEAD at preflight: `95721e4c066c2c4654b64b19067aaefe19dc103d` with uncommitted changes, not an attested clean build. No cloud resources were used. This checks worker behavior, not service API cancellation, whole-tenant teardown, DMA isolation, or Nitro hardware.

## Replay from the repository root

```sh
run_dir=$(mktemp -d)
env -u JCODE_INPUT_STAGE JCODE_SMOKE_DESCENDANTS=1 \
  JCODE_PREBUILT="$PWD/target/hook-final-70b38ad08/jcode" \
  RUSTC_QEMU_RUN_DIR="$run_dir" ./scripts/run-qemu-rustc.sh
```

## Fresh serial excerpts

```text
[rust-kernel] scripted acceptance 59-hook-group passed
[rust-kernel] scripted acceptance 61-jexec-diag passed
jcode exec-worker: overlapping peer hook completed after target group was reaped
jcode exec-worker: overlapping peer hook completed after timed-out group was reaped
[rust-kernel] scripted acceptance 62-jexec-peer passed
[rust-kernel] M1+M2+M3a-i self-tests passed; exiting QEMU cleanly
```

Observed SHA-256 digests (not golden outputs):

| Artifact | SHA-256 |
| --- | --- |
| Prebuilt worker and staged guest copy (both match manifest) | `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797` |
| Guest `esp/EFI/BOOT/BOOTX64.EFI` | `0824592668dd147b53c5d1f0f28868d1cb820ff05b260913cb511d9cd6c5420b` |
| `qemu-rustc.serial.log` | `5fbbb5ccd0abf9311649f9fdb4f05272e8ec1b3e965bcbda8d24306cbc73771f` |
