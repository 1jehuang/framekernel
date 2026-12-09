# Writable shared-frame admission under CAS pressure, 2026-12-09 UTC

`8ca89d7` keeps the immutable cache's 98,304-live-frame ceiling and private-copy fallback. A charged writable frame instead has a counter reserved for its physical frame number at boot. New SHM owners do not consume a hash slot or allocate metadata at fault time. Both classes use the same lock, checked `step` transitions, shootdown-before-release path, and original final uncharge. This costs four additional bytes per 4 KiB frame **of the physical span**, including holes. It does not make physical memory or tenant quota unlimited.

## Pressure differential

Run `RK_SHARED_FRAME_PRESSURE=1 scripts/run-qemu-rustc.sh` locally. `cbd3917` stages an additive `.once` workload; the native and guest execute the same binary against the same staged toolchain files. It pins 98,305 distinct immutable pages, writes 1,024 pages of a new shared file, unmaps the writer, checks every byte written through a second mapping and reads the final page via `pread`. The guest must return zero and produce the native receipt byte for byte.

| Kernel | Result | Serial SHA-256 |
|---|---|---|
| Parent `63be463` + pressure fixture only | SIGSEGV inside `01-shared-frame-pressure`, guest status 65547, QEMU 35 | `542fbb4705a0e5780e3e81d42e07f1e10f823d2039261c4839e526c0b428338b` |
| `8ca89d7` + same fixture | Guest status 0, full compiler acceptance PASS | `5cf9d34f94abd17d4ff4f3f8af3d8553c81c6797cd2c713d9487fc6e737e3530` |

Both guest logs reported 98,301 resident immutable cache entries after the probe. The passing guest and native receipt both read `pressure: immutable=98305 checksum=9076954 writable-aliases=1024`. The guest also passed existing `memory.max` OOM/uncharge and dirty shared-file snapshot gates. `cargo kani -p hal --harness issued_frame_admitted_under_cache_pressure` passed (Kani 0.68.0, CBMC 6.11.0). This is a four-frame bounded admission/lifetime proof, not an unbounded proof of the whole registry.

## Original source link

Local KVM replay used a clean archive of `226bd37` plus the production admission changes of `8ca89d7`, with the original `a644a30` Jcode source stage, lock hash, linker wrapper, single-job configuration and descendants/late-seed options from `source-worker-5084e3d.md`. No prebuilt worker, hosted builder or paid resource was used. The EFI SHA-256 was `3b13b09d4858424c895465ef75b30cdc6d93dd6c6ecfb9bb6ca237a5ed7fae61`.

The original workload linked `zerofrom-derive` and compiled its consumers `zerofrom` and `yoke-derive` without the prior first-store fault. A fresh native Bubblewrap build of `zerofrom-derive` using the original staged tools completed in 4.59 s with ELF SHA-256 `978effe1421173b60bb08459e19a1be0d9d108bcf1c99424204bb2b429dc75c0`. This digest is native only. Successful consumer compilation is guest link evidence, not a byte comparison of the guest ELF or a full worker receipt.

A separate diagnostic boot of `8ca89d7` subsequently compared the complete linked guest ELF with that native artifact. The only kernel change was an early fixture at the source-workload entry point: build `--package zerofrom-derive` with the original source, paths, config and tools, then read both files from the returned guest VFS and compare their contents. The native artifact was included as read-only input, not used as the compiler output. To keep this diagnostic separate from the worker, the fixture restored `Cargo.toml` from a byte-identical staged sibling before invoking Cargo. The guest build completed in 5.03 s: `guest=4077688 native=4077688 first_difference=None`; QEMU exited 33. Diagnostic serial SHA-256: `9c0a1564476994211f76a69ededc2956daa1b5f72839eb99ce4da6f45f8e1e0d`. Thus the guest ELF also hashes to `978effe1421173b60bb08459e19a1be0d9d108bcf1c99424204bb2b429dc75c0`. This focused comparison is not a full-worker receipt.

**Full-source replay outcome:** the original guest built and linked the entire `jcode` executable in 9m 24s. The freshly built worker started and matched all 16 outstanding read request IDs. The subsequent smoke test panicked at `jcode_exec_smoke.rs:190`: `cancelled hook 3031 remains live or unreaped`. After several minutes without further progress the local replay was stopped. There is no successful cancellation, teardown or full-worker receipt. Original replay serial SHA-256: `ea3386cf234ca6b600d7059ffa4a5dca01315ef1e43484ae368e2f47a2c7c5c3`.
