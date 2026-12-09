# Local live-worker thaw: pinned EFI comparison

Both runs used `git archive ee006ab`, its unchanged guest and runner, one KVM vCPU, 8 GiB, no NIC and the same OVMF templates. The worker SHA-256 was `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`, and the guest controller SHA-256 was `7a477379d87742905151a996346c3d7ee6f6bec4b2846b487d0301c6e662b8fe` in both runs.

The archived EFI faults reading a writable ELF load segment after the original worker has been reaped. A fresh `ee006ab` EFI completes RPC 2. This isolates the observed failure to the EFI artifact, not a change to the guest protocol or a relaxation of isolation. The archived EFI's source revision is unverified, so this comparison does not attribute the fault to a specific commit. No new kernel patch was needed. This covers tree-internal pipes, not external reconnection or bare metal.

To rerun against the intended source, build the EFI into a dedicated target directory rather than implicitly consuming the shared release image. Prepare the standard usertest ELFs first (`scripts/build-usertests.sh`) if not already built.

```sh
export CARGO_TARGET_DIR="$PWD/target/live-worker-efi"
RK_REQUIRE_IOMMU=0 rustup run stable cargo build --release --features xboot-principal -p boot-uefi --target x86_64-unknown-uefi
PEER_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi" PEER_WORKER_BIN="$WORKER" scripts/run-qemu-live-worker.sh
```

## Archived EFI (runner exit 1)

EFI SHA-256: `884f92e027ea2cb19b50f010cd1cdb50bc3167bbfab29d1fefb249699bd00b53`. Full serial SHA-256: `c93aa3bf04d82d6c9af92e4d6e3284df50e362136e77feb7a729e49813fd126c`. Selected serial lines:

```text
LIVE-RPC controller=120 id=1 ok
LIVE-FREEZE controller=120 snapshot=1
LIVE-REAP original=3000
LIVE-FREEZE controller=120 snapshot=0
[rust-kernel] user #PF err=0x4 rip=0xe00743313c addr=0xe010918fa8: signo=11 si_code=0x1
[rust-kernel] user #PF err=0x4 rip=0xe00742f365 addr=0xe0108f5150: signo=11 si_code=0x1
LIVE-RPC-NO-RESULT id=2 eof=1 error=0
LIVE-WORKER-FAIL line=90 Success
```

## Rebuilt EFI (runner exit 0)

EFI SHA-256: `72168a9530eacc35328b112f62e41b8eb13744e25c10dedfbbeb7bf0a9c02595`. Full serial SHA-256: `22c4768c8ba981840afc8dfb01e06c37fa594033ec3ae0b0dc8dfa6063dc3217`. Selected serial lines:

```text
LIVE-RPC controller=120 id=1 ok
LIVE-FREEZE controller=120 snapshot=1
LIVE-REAP original=3000
LIVE-FREEZE controller=120 snapshot=0
LIVE-RPC controller=120 id=2 ok
LIVE-RESTORED worker=3000 original=3000
LIVE-WORKER-PASS original=3000 restored_controller=3009
```
