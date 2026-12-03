#!/usr/bin/env bash
# One command for the matched 4-system metal comparison on the same .metal
# type and the same rootfs tar: rust-kernel guest (aws-metal-boot-test.sh,
# BIOS, workload-bench), AL2023 chroot, gVisor (systrap+kvm), Firecracker.
# All four run in parallel on separate instances, each with its own TTL guard
# and self-termination; scripts/aws-reap.sh runs at the end regardless.
# Output: per-system logs in target/4way-<stamp>/ and table.md (bench-table.py).
# DRY_RUN=1: build everything, launch nothing.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export AWS_METAL_TYPE="${AWS_METAL_TYPE:-c7i.metal-24xl}" SAMPLES="${SAMPLES:-7}"
export ROOTFS_TAR="${ROOTFS_TAR:-$ROOT/target/rustc-rootfs.tar}"
# Results must be attributable to one commit: refuse a dirty tree (tracked
# changes in kernel/hal/boot/usertest/scripts) unless ALLOW_DIRTY=1, which is
# stamped into the output as rev=<sha>-dirty.
REV=$(git -C "$ROOT" rev-parse --short=12 HEAD)
DIRTY=$(git -C "$ROOT" status --porcelain --untracked-files=no -- crates scripts Cargo.toml Cargo.lock)
if [[ -n "$DIRTY" ]]; then
  if [[ "${ALLOW_DIRTY:-0}" != 1 ]]; then
    echo "[4way] refusing: dirty tree (commit/stash, or ALLOW_DIRTY=1):" >&2; echo "$DIRTY" >&2; exit 2
  fi
  REV="$REV-dirty"
fi
[[ "${SKIP_ROOTFS_BUILD:-0}" == 1 ]] || { "$ROOT/scripts/build-usertests.sh" >/dev/null && "$ROOT/scripts/build-rustc-rootfs.sh" >/dev/null; } || { echo "[4way] usertests/rootfs build failed" >&2; exit 1; }
OUT="$ROOT/target/4way-$(date +%Y%m%d-%H%M%S)-$REV"; mkdir -p "$OUT"
TAR_SHA=$(sha256sum "$ROOTFS_TAR" | cut -c1-16)
printf 'rev=%s tar_sha256=%s type=%s samples=%s date=%s\n' "$REV" "$TAR_SHA" "$AWS_METAL_TYPE" "$SAMPLES" "$(date -u +%FT%TZ)" | tee "$OUT/stamp"
# c8a (AMD Nitro) is UEFI-only: boot the BIOS image via hybrid (uefi-preferred) AMI.
case "$AWS_METAL_TYPE" in c7i*) RK_BOOT_MODE_DEFAULT=bios ;; *) RK_BOOT_MODE_DEFAULT=hybrid ;; esac
BIOS_FEATURES="${BIOS_FEATURES:-workload-bench}" BOOT_MODE="${RK_BOOT_MODE:-$RK_BOOT_MODE_DEFAULT}" MAX_WAIT_SECS="${RK_MAX_WAIT_SECS:-2400}" \
  "$ROOT/scripts/aws-metal-boot-test.sh" > "$OUT/rk.log" 2>&1 & P1=$!
MAX_WAIT_SECS=2400 "$ROOT/scripts/aws-linux-baseline.sh" > "$OUT/linux.log" 2>&1 & P2=$!
MAX_WAIT_SECS=4800 "$ROOT/scripts/aws-gvisor-baseline.sh" > "$OUT/gvisor.log" 2>&1 & P3=$!
MAX_WAIT_SECS=2400 "$ROOT/scripts/aws-firecracker-baseline.sh" > "$OUT/fc.log" 2>&1 & P4=$!
rc=0
for n in "rk:$P1" "linux:$P2" "gvisor:$P3" "fc:$P4"; do
  wait "${n#*:}" && echo "[4way] ${n%%:*} ok" || { echo "[4way] ${n%%:*} FAILED (see $OUT/${n%%:*}.log)"; tail -5 "$OUT/${n%%:*}.log"; rc=1; }
done
if [[ "${DRY_RUN:-0}" != 1 ]]; then
  "$ROOT/scripts/aws-reap.sh" >> "$OUT/reap.log" 2>&1 || true
  ID=$(grep -o 'i-[0-9a-f]\{17\}' "$OUT/rk.log" | head -1)
  [[ -n "$ID" ]] && cp "/tmp/rk-console-$ID.all.log" "$OUT/rk-console.log"
  { echo "<!-- $(cat "$OUT/stamp") -->"; python3 "$ROOT/scripts/bench-table.py" "$OUT/rk-console.log" "$OUT/linux.log" "$OUT/gvisor.log" "$OUT/fc.log"; } | tee "$OUT/table.md"
fi
exit $rc
