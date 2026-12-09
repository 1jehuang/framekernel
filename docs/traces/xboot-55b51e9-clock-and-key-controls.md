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
