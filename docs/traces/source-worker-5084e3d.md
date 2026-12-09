# Local source-built worker attempt, 2026-12-09 UTC

**Blocked before worker startup.** Local QEMU/KVM, 02:17:57 to 02:20:12 UTC. While linking `zerofrom-derive v0.1.6` as a proc-macro shared object, LLD 23.1.5 faulted in `lld::elf::writeEhdr + 40`, called by `writeResult`. The guest reported `user #PF err=0x6 rip=0x80102a91f8 addr=0x8022387000: signo=11 si_code=0x1`. LLD already had `--no-mmap-output-file` and `--threads=1`. This is the first fatal symptom, not a root-cause diagnosis. Cargo exited 101, the kernel asserted `Jcode build failed`, and QEMU exited 35 instead of 33. No worker binary or worker acceptance receipt resulted.

## Replay from the Framekernel checkout

```bash
set -euo pipefail
r=$(mktemp -d)
mkdir "$r/kernel"
git archive 5084e3d5d77198cab70766ad39453e2be4a914e5 | tar -x -C "$r/kernel"
cd "$r/kernel"
scripts/stage-jcode-workload.sh "$HOME/jcode" "$r/stage"
env -u JCODE_PREBUILT JCODE_INPUT_STAGE="$r/stage" \
  JCODE_SMOKE_DESCENDANTS=1 JCODE_SMOKE_LATE_SEED=1 scripts/jcode-acceptance.sh
```

Both sources were Git archives, excluding uncommitted edits. Staging pinned Jcode `a644a30ea54c4f41955623905aa0b9400eb00a81`, verified Cargo.lock SHA-256 `bf2c9d2e06ad07ebff2e0136664dd10400735516e9d97f1afb2689f329134973`, and resolved locked offline metadata. Toolchain: rustc 1.99.1 (`58cf8f9c3`), cargo 1.99.1 (`5f94df478`). No prebuilt Jcode, cloud runner, or git worktree was used. The strict prebuilt receipt recorded in `650a9b0` is separate. This revision stages `62-jexec-peer` only in prebuilt-only mode, so even a future source-mode workflow pass alone would not establish strict peer coverage.

Observed `kernel/target/qemu-rustc.serial.log` SHA-256: `80178f59c0a2215caa18c07f445774ff492f338ae18a769f5182cf4c7da9aad5`. Guest `BOOTX64.EFI`: `c988b18476a1ffb70ebac6cbc7608781be9956711f17ae8c453c419f46f7019f`.
