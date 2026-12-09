# Shared anonymous pages across fork and unmap

On December 9, 2026, a local two-vCPU QEMU/KVM guest passed both focused cases with the EFI and static conformance executable built from tracked revision `d2553228c22ea96fc86491ee7268d2fdc4da1668`. The root filesystem was reused; the executable compiled in the pinned tree compared byte-for-byte equal to the executable staged for the preceding guest run. This was not a clean build of the entire disk image.

In `mmap_shared_anon_unmap` the first child unmaps page one, changes protection on page two and inverts its bytes. After the child exits the parent checks all 8,192 bytes. A second child waits until the parent unmaps both pages, verifies all 8,192 bytes, and writes and reads back one byte. The strengthened case also passed on native Linux. This checks user-visible mappings; it does not observe TLB acknowledgements or establish when a physical frame becomes reusable.

## Guest receipt

```
LTP xfail-list /dev/null fd=3 bytes=0 errno=0
LTP mmap_shared_anon       PASS
LTP mmap_shared_anon_unmap PASS
LTP summary pass=2 fail=0 xfail=0 xpass=0 total=2
```

QEMU exited 33. `scripts/check-ltp-result.py` accepted the table and exit code. Local receipt directory: `fork-pinned.PNL6DpcD` under the run's scratch directory.

| Artifact | SHA-256 |
| --- | --- |
| EFI | `c9bc3112917ab636b0a80733219a93dade90be5bd623aee0b99a16c564e651b5` |
| Static conformance executable | `23b9cc7c6e26c46be94629f014afacd44bd0e07b2d45ffa3f6bedddc43929420` |
| Guest serial log | `15d3f1d5034fad56c291a723d78811f6323b779fa76d5dcfd91e481e9bc7b73e` |

For a focused replay, use the staging and QEMU configuration in `scripts/run-qemu-ltp.sh` at the pinned revision, but set `workspace/acceptance.d/05-ltp.run` before archiving the rootfs to the following **five lines**. Require both named PASS rows, the exact two-case summary above, and guest exit 33. The unmodified runner selects the full conformance suite instead.

```
/workspace
/bin/ltp_conform
/dev/null
mmap_shared_anon
mmap_shared_anon_unmap
```

With the updated checker, validate the captured exit code and table together:

```sh
python3 scripts/check-ltp-result.py "$guest_rc" result.log mmap_shared_anon mmap_shared_anon_unmap
```
