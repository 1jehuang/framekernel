# Portable restore: authentication controls pass, same-key clock check fails

Source: `55b51e9e6116ca4fffe3f124cf079baa32eaf7b0`, local QEMU/KVM, single bootstrap tenant. Run `scripts/run-qemu-xboot.sh`. This run used `git archive` and changed only the shell provenance recorder to record the archive revision instead of calling Git in it. No real keys or tenant data are needed.

| Boot | Observation | Serial SHA-256 |
|---|---|---|
| A, export | Firmware key accepted, local thaw passed, sealed image exported | `112112da96b0700c8dfa1fbbd4a5d8a655716924ec5862caf9c2bd4ce5c573c4` |
| A, import | Firmware key accepted; clone resumed, but both monotonic reads exceeded the fixture's two-second window. Exit 134, not 42. | `f399e9e4d58ef3b2d73326cdd2ef50bdadea2c480250c2d8415c86c0667f63d2` |
| B, import | Different firmware key accepted, import returned `-EINVAL` | `2844bf78301b5593991f10e3069fd0a28cfb9f03a99df994a12ce62fe00dbd23` |
| A with runtime access, import | Firmware key explicitly refused for `RUNTIME_ACCESS`, import returned `-EINVAL` | `94455d3279482ea35ae547d1b3763b8552aa2b657561b2ce7bf6af129079ec4d` |

The normal script stopped at boot 2. Boots 3 and 4 were independent invocations of the same archived `boot` function with the rejection fixture enabled. The image extracted from each receiver tar compared byte-for-byte equal to the export (`8c6b1fe716dc095298a933036045978c378e7fff5d3d58839eb0e2452225c03f`); all boots used EFI `7f3548fce0ce5d542f86ed7ba77f244ca541ef6680e9264808ed74069755c2a2`.

Boot 2 recorded `frozen=2966057127`, `libc=8694551285`, `syscall=8694555103` ns (`bad=34`). This receipt does not distinguish setup latency from an incorrect restored time origin. It is not a passing four-boot run, a cross-host hardware result, or proof that different workers on a single boot have distinct principals.

### Local diagnosis and repair

Three more receivers using the original EFI and sealed image reproduced `bad=34` (6.75 to 22.95 seconds beyond the mark). Scratch-only instrumentation showed that the reconstructed guest origin was **2,966,058,056 ns**, only 929 ns after the userspace freeze mark. The delay came *after* dispatch, not from image setup or a new-boot clock origin. QEMU vCPU samples repeatedly landed in the user page-fault entry stub. On a restored stack fault, the full and shadow PML4 entries were `0x394a007` and `0x394a027`: identical except for the hardware Accessed bit. Treating that as a repair cleared the shadow bit, returned to the same instruction, and let the hardware set the bit and fault again before the CoW handler ran.

Ignoring only the Accessed difference lets the real page-fault handler run. No clock arithmetic or timing threshold changed. With the repair and no diagnostic instrumentation, the original sealed image passed three receiver replays (12 to 13 ms for the whole workload). A fresh four-boot run of the archived fixture plus the fix also passed: local thaw, same-key cross-boot thaw, different-key rejection, and runtime-visible-key rejection. EFI SHA-256 `b26f0bd3c7ec72f2065b61aba756167eec8a59ec9313de02aa4ae5ebc4b418c6`, same-key receiver serial SHA-256 `0d9e84bae936704a26ff7c63182533d4e613afdad45365f3bd4cc56f723f5612`. This was local QEMU/KVM only.

### Fresh workspace-image runs with clock receipts

Two consecutive `scripts/run-qemu-xboot.sh` runs in the shared development checkout passed all four boots. The same-key receivers rejected the truncated image without publishing a handle, then resumed the intact 948362-byte image. The deltas below go from the userspace sample before freeze to the first resumed samples, not the duration of import or thaw. The two-second monotonic allowance was unchanged.

| Run | libc monotonic (ns) | syscall monotonic (ns) | realtime (ns) | Receiver serial SHA-256 |
|---|---:|---:|---:|---|
| `run.3lLKhR3Q` | 206286 | 209115 | 12915297939 | `75123a7383cc58352aa8b80ffe08facfb89206177334e56fbd13b58e74c893dd` |
| `run.FLAAY5rG` | 190608 | 192810 | 10907110942 | `3868ff1c0cca762212282019059eda95b6345c1d93565b7d9d1df389c7b9a180` |

RTC wall time included the intervening boots. The targeted KPTI Verus root passed with 108 obligations verified and all four mutants rejected, including restoring the old full-entry equality check. These runs used local QEMU/KVM and serial transfer, not durable object publication or Nitro hardware.
