# Portable ioctl admission: local ring-3 differential

The focused fixture invokes both `RK_IMPORT` and `RK_EXPORT` on an open snapshot control file, with a null request pointer. The assigned guest must report `EFAULT` for both; the unassigned guest must report `EPERM` for both. Each guest checks the actual syscall results before printing its receipt. The diagnostic changes the fixture launcher and test program, not the syscall dispatcher, usercopy, or image decoder. The second firmware key is immaterial: these requests must stop before key derivation. This tests errno precedence, not production launcher authentication or all allocation paths.

Replay separately from full cross-boot acceptance, on a local KVM machine:

```bash
set -eu
repo=$PWD
d=$(mktemp -d)
git archive a624c1b | tar -x -C "$d"
cd "$d"
git apply "$repo/scripts/fixtures/xboot-unassigned-control-a624c1b.patch"
XBOOT_RUN_DIR="$d/receipt" scripts/run-qemu-xboot.sh
```

Both local boots passed on `a624c1b`. Serial SHA-256:

```text
8cef25928c10a5c272b24f81fac254a4ecd2e16f04804b4b070db13487c42b1a  assigned.log
0b1db40b975c69ac2e7804669cda1277aa0110242260b13f9a147202913c5cd8  unassigned.log
```
