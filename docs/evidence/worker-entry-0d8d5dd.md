# Clean worker candidate: linked entry checks and guest verdict

Source: `git archive 0d8d5dd`. Local QEMU/KVM with `JCODE_SMOKE_DESCENDANTS=1`, `JCODE_PREBUILT` set to the strict worker from `docs/evidence/jcode-worker-70b38ad08.json`, a private `RUSTC_QEMU_RUN_DIR`, and `scripts/run-qemu-rustc.sh`. `cmp` confirmed the staged EFI matched the linked image. Observed SHA-256 (not reproducible-build requirements):

| Artifact | Digest |
|---|---|
| Staged EFI | `8124df3d2e81e0ac2d451df0da4447f08e0ac7c0421efdb034182148d7e14854` |
| Matching PDB | `e432a0bc16aaea360c4ca965bb6bc5a519a193e47b95f72f3805350f80a4214a` |
| Guest serial | `44030602ea7cfb3d91d9fe3306304fddee0aa508c1e16c0082f335006e634e7e` |

From the archived source, with `EFI` pointing to the staged `BOOTX64.EFI` and `PDB` to `target/x86_64-unknown-uefi/release/boot_uefi.pdb`:

```sh
python3 scripts/verify-ring3-gate.py
python3 scripts/verify-entry-asm.py --with-usercopy "$EFI" "$PDB"
python3 scripts/verify-entry-asm.py --selftest "$EFI" "$PDB"
python3 scripts/test-entry-usercopy-compose.py "$EFI" "$PDB"
```

The source gate passed. The linked checker accepted 39 contracts across 665 paths, both copy sites and the EFAULT continuation, and nine direct-call windows. The 44 instruction controls and five premise controls produced the expected verdicts. An offline image with consistently shifted guard references in all nine windows was rejected by the composition check. Bounds include the checker's explicit instruction semantics, Rust call contracts, and direct-call coverage; this is not proof of every kernel entry path or of real hardware behavior.

**Workload verdict: failed.** `46-rooted-handle` passed. `47-bwrap` reported `ENOENT` opening procfs paths (interleaved messages for `/proc/3000/ns/ns` and `/proc/self`); QEMU exited 35. The strict worker did not run. The successful entry checks above apply to this very image, not to a successful sandbox launch.
