# Pinned source replay after the immutable-base export repair

Local QEMU/KVM, December 9, 2026 UTC. This is Jcode source pin `a644a30ea54c4f41955623905aa0b9400eb00a81` with the hook backport, not the `70b38ad08` candidate. Staging manifest hook patch SHA-256: `2e3580986c8f117cc433c08fcd74404b3135c1e7378f169d86842d07f370e890`. Guest Cargo.lock SHA-256: `bf2c9d2e06ad07ebff2e0136664dd10400735516e9d97f1afb2689f329134973`. The exporter source matches `c623534`.

| Run artifact | SHA-256 |
| --- | --- |
| BOOTX64.EFI | `9c11098d9a9b79d65cd674f1d8760e15e13d950fba21f434532c3ff5d3ef9074` |
| rootfs tar | `29e6221f6f270f159e9b6686d8c22300733eab9cffa9eab1f89aeda11f1d178c` |
| full uncompressed serial | `fc42e010124da53bf00cf6bb992c5c550ad9d9c7cfa1b6ab8400df0833924e98` |

Verify the last row with `gzip -dc docs/evidence/hook-cancellation/pinned-source-after-export-fix.txt.gz | sha256sum`.

Both guest builds completed (8m19s and 9m12s) and passed their post-drop checks. The guest-built worker passed strict `61-jcode-exec` and `62-jexec-peer`. `snapshot_threads_accept(1)` exported, imported and thawed successfully, followed by both tree snapshot cases. Before `c623534`, the 65,536 private-record limit rejected the immutable source-root name table in `base_key` with `ENOSPC`. Insufficient caller output capacity instead returns `ERANGE`.

**Overall suite failed.** After the threaded and tree tests, `snapshot_image_accept` passed its tamper checks and thawed two clones, then failed line 628: `n < (2L << 20)`. The sealed image was 6,851,055 bytes, of which 5,201,838 were the workspace section. The non-workspace remainder was 1,649,217 bytes. This is a fixture size assertion, not a second `RK_EXPORT` error or a complete runner pass.

Focused accounting replay: `scripts/test-snapshot-image-budget.sh` executes the C accounting helper used by the guest against synthetic v4 framing at the recorded dimensions. The helper requires process bytes (including the workspace length word and seal) <2 MiB, workspace payload <=6 MiB, and sealed total <=7 MiB. The guest **additionally retains the original sealed total <2 MiB gate** after compact membership landed in `52b8646`. The historical dimensions pass accounting only, not that final gate. The replay covers each accounting boundary independently, a one-byte inflated workspace length, `UINT64_MAX`, and short/long trailer framing. It does not validate workspace internals, authenticate a seal, run import/thaw, or prove that the compacted guest image fits. The guest fixture compiled locally with `gcc -O2 -Wall -Werror -fPIE -pie`; no new QEMU or cloud run was performed here.
