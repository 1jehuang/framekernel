# Secondary CPU access protection, four local QEMU boots

Kernel source: `08418f6d58f00513f88bfa6f0f86a5674fe134a9`. The runner instrumented an archive to read CR4 before each secondary CPU registered online. These are TCG results, not physical host qualification. The usercopy probe is a guest-wide result, not a separate functional probe on every AP.

The filenames encode the expected CR4 bits: 0 = neither feature, 1 = SMEP only, 2 = SMAP only, 3 = both. Each `.txt` is a filtered excerpt with CRLF normalized to LF. `full-logs.sha256` identifies the original, unfiltered logs, **not** these excerpts.

From the repository root, replay all four excerpts with the checker from `46297a5` or later:

```sh
set -e
for bits in 0 1 2 3; do
  python3 scripts/check-ap-access-readback.py "docs/evidence/ap-access-08418f6/ap-$bits.txt" "$bits"
done
```

To rerun the guest experiment rather than replay the excerpts, use `bash scripts/run-qemu-ap-access-readback.sh` from a checkout of the kernel source above. The runner prints the directory containing the new logs. Timing and full-log digests may differ.
