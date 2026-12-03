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
# The rk guest's per-workload sample count is a kernel build-time constant:
# build it with the same n as the baselines (crates/kernel WORKLOAD_BENCH_REPEATS).
export RK_WORKLOAD_SAMPLES="$SAMPLES"
export ROOTFS_TAR="${ROOTFS_TAR:-$ROOT/target/rustc-rootfs.tar}"
# Results must be attributable to one commit: refuse a dirty tree (tracked
# changes in kernel/hal/boot/usertest/scripts) unless ALLOW_DIRTY=1, which is
# stamped into the output as rev=<sha>-dirty.
# BENCH_REV=<sha> (with RUNNER_BUILD=1): measure that committed rev, built on the
# runner, independent of the local checkout state.
if [[ -n "${BENCH_REV:-}" ]]; then
  REV=$(git -C "$ROOT" rev-parse --short=12 "$BENCH_REV^{commit}") || exit 2; DIRTY=
else
REV=$(git -C "$ROOT" rev-parse --short=12 HEAD)
DIRTY=$(git -C "$ROOT" status --porcelain --untracked-files=no -- crates scripts Cargo.toml Cargo.lock)
fi
if [[ -n "$DIRTY" ]]; then
  if [[ "${ALLOW_DIRTY:-0}" != 1 ]]; then
    echo "[4way] refusing: dirty tree (commit/stash, or ALLOW_DIRTY=1):" >&2; echo "$DIRTY" >&2; exit 2
  fi
  REV="$REV-dirty"
fi
# c8a (AMD Nitro) is UEFI-only: boot the BIOS image via hybrid (uefi-preferred) AMI.
case "$AWS_METAL_TYPE" in c7i*) RK_BOOT_MODE_DEFAULT=bios ;; *) RK_BOOT_MODE_DEFAULT=hybrid ;; esac
RK_BOOT_MODE="${RK_BOOT_MODE:-$RK_BOOT_MODE_DEFAULT}"
if [[ "${RUNNER_BUILD:-0}" == 1 ]]; then
  # No local cargo (operator laptop): build image + rootfs on the cloud runner at
  # this exact clean rev and use them as PREBUILT_IMG / ROOTFS_TAR.
  [[ "$REV" != *-dirty ]] || { echo "[4way] RUNNER_BUILD builds HEAD only; uncommitted changes would not be in the run" >&2; exit 2; }
  J=$(BIOS_FEATURES="${BIOS_FEATURES:-workload-bench}" "$ROOT/scripts/cloud-qemu.sh" --rev "$REV" scripts/build-4way-inputs-job.sh $([[ "${SNAP_BENCH:-0}" == 1 ]] && echo snap) $([[ "${FORKRSS_BENCH:-0}" == 1 ]] && echo forkrss) "samples=$SAMPLES" 2>&1 \
      | tee /dev/stderr | sed -nE 's/.*job ([^ ]+) rc=0.*/\1/p' | tail -1)
  [[ -n "$J" ]] || { echo "[4way] runner input build failed" >&2; exit 1; }
  D="$ROOT/target/cloud-qemu/$J"
  zstd -dqf "$D/rust-kernel-bios.img.zst" -o "$D/rust-kernel-bios.img"
  zstd -dqf "$D/rustc-rootfs.tar.zst" -o "$D/rustc-rootfs.tar"
  export PREBUILT_IMG="$D/rust-kernel-bios.img" ROOTFS_TAR="$D/rustc-rootfs.tar" RK_BENCH_RUNNER="$D/rk-bench-runner"
  # The runner image is the hybrid (pMBR GRUB + ESP) layout; its uefi-preferred AMI
  # boots legacy BIOS on c7i and UEFI on c8a.
  RK_BOOT_MODE=hybrid
else
  [[ "${SKIP_ROOTFS_BUILD:-0}" == 1 ]] || { "$ROOT/scripts/build-usertests.sh" >/dev/null && "$ROOT/scripts/build-rustc-rootfs.sh" >/dev/null; } || { echo "[4way] usertests/rootfs build failed" >&2; exit 1; }
fi
# The stamp must name the rev the measured image was built from, not local HEAD.
# RUNNER_BUILD sets it; with a caller-supplied PREBUILT_IMG, IMAGE_REV is required.
HEAD_REV=$REV
if [[ "${RUNNER_BUILD:-0}" == 1 ]]; then IMAGE_REV="$REV"
elif [[ -n "${PREBUILT_IMG:-}" ]]; then
  [[ -n "${IMAGE_REV:-}" ]] || { echo "[4way] PREBUILT_IMG needs IMAGE_REV=<rev the image and rootfs were built at>" >&2; exit 2; }
else IMAGE_REV="$REV"; fi
REV="$IMAGE_REV"
OUT="$ROOT/target/4way-$(date +%Y%m%d-%H%M%S)-$REV"; mkdir -p "$OUT"
TAR_SHA=$(sha256sum "$ROOTFS_TAR" | cut -c1-16)
IMG_SHA=$(sha256sum "${PREBUILT_IMG:-/dev/null}" | cut -c1-16)
printf 'rev=%s img_sha256=%s tar_sha256=%s launch_head=%s type=%s samples=%s date=%s\n' "$REV" "$IMG_SHA" "$TAR_SHA" "$HEAD_REV" "$AWS_METAL_TYPE" "$SAMPLES" "$(date -u +%FT%TZ)" | tee "$OUT/stamp"
# TTL = measured per-sample wall secs x SAMPLES x 1.5, floor TTL_FLOOR_SECS (boot,
# setup). Per-sample secs: launch-to-done / 8 iterations of the n=7 c7i.metal run
# (target/4way-20261203-041028-*): rk 448s, linux ~83s, fc ~83s, gvisor (both
# platforms) ~170s. Same formula as scripts/c8a-combined.sh's spend guard.
: "${RK_SAMPLE_SECS:=56}" "${LINUX_SAMPLE_SECS:=11}" "${GVISOR_SAMPLE_SECS:=22}" "${FC_SAMPLE_SECS:=11}" "${TTL_FLOOR_SECS:=900}"
# SNAP_BENCH=1 (live-snapshot workload, scripts/snap-bench-host.py) adds
# SNAP_EXTRA_SECS to every instance: 2 sizes x SNAP_SAMPLES checkpoint rounds.
: "${SNAP_BENCH:=0}" "${SNAP_EXTRA_SECS:=1200}"
# FORKRSS_BENCH=1 (fork_rss 64/512/2048 MB RSS, n=30, once per system) adds FORKRSS_EXTRA_SECS.
: "${FORKRSS_BENCH:=0}" "${FORKRSS_EXTRA_SECS:=600}"
ttl() { local t=$(( $1 * SAMPLES * 3 / 2 )); (( t > TTL_FLOOR_SECS )) || t=$TTL_FLOOR_SECS; [[ "$SNAP_BENCH" == 1 ]] && t=$((t + SNAP_EXTRA_SECS)); [[ "$FORKRSS_BENCH" == 1 ]] && t=$((t + FORKRSS_EXTRA_SECS)); echo "$t"; }
run_sys() {
  case $1 in
    rk) BIOS_FEATURES="${BIOS_FEATURES:-workload-bench}" BOOT_MODE="$RK_BOOT_MODE" MAX_WAIT_SECS="${RK_MAX_WAIT_SECS:-$(ttl "$RK_SAMPLE_SECS")}" \
          "$ROOT/scripts/aws-metal-boot-test.sh" ;;
    linux) MAX_WAIT_SECS="${LINUX_MAX_WAIT_SECS:-$(ttl "$LINUX_SAMPLE_SECS")}" "$ROOT/scripts/aws-linux-baseline.sh" ;;
    gvisor) MAX_WAIT_SECS="${GVISOR_MAX_WAIT_SECS:-$(ttl "$GVISOR_SAMPLE_SECS")}" "$ROOT/scripts/aws-gvisor-baseline.sh" ;;
    fc) MAX_WAIT_SECS="${FC_MAX_WAIT_SECS:-$(ttl "$FC_SAMPLE_SECS")}" "$ROOT/scripts/aws-firecracker-baseline.sh" ;;
  esac > "$OUT/$1.log" 2>&1
}
# WAVE_SIZE (default 4 = all parallel): run at most this many instances at
# once, e.g. when the Spot vCPU quota only fits 1-2 metal hosts. c8a-combined.sh
# derives it from the quota preflight. Longest (rk) goes first.
WAVE_SIZE="${WAVE_SIZE:-4}"; (( WAVE_SIZE >= 1 )) || WAVE_SIZE=1
rc=0; SYS=(rk gvisor linux fc)
for ((w = 0; w < ${#SYS[@]}; w += WAVE_SIZE)); do
  wave=("${SYS[@]:w:WAVE_SIZE}"); pids=()
  (( WAVE_SIZE < ${#SYS[@]} )) && echo "[4way] wave $((w / WAVE_SIZE + 1)): ${wave[*]}"
  for s in "${wave[@]}"; do run_sys "$s" & pids+=("$s:$!"); done
  for n in "${pids[@]}"; do
    wait "${n#*:}" && echo "[4way] ${n%%:*} ok" || { echo "[4way] ${n%%:*} FAILED (see $OUT/${n%%:*}.log)"; tail -5 "$OUT/${n%%:*}.log"; rc=1; }
  done
done
if [[ "${DRY_RUN:-0}" != 1 ]]; then
  "$ROOT/scripts/aws-reap.sh" >> "$OUT/reap.log" 2>&1 || true
  ID=$(grep -o 'i-[0-9a-f]\{17\}' "$OUT/rk.log" | head -1)
  [[ -n "$ID" ]] && cp "/tmp/rk-console-$ID.all.log" "$OUT/rk-console.log"
  { echo "<!-- $(cat "$OUT/stamp") -->"; SAMPLES="$SAMPLES" python3 "$ROOT/scripts/bench-table.py" "$OUT/rk-console.log" "$OUT/linux.log" "$OUT/gvisor.log" "$OUT/fc.log"; } | tee "$OUT/table.md"
  if [[ "$SNAP_BENCH" == 1 ]]; then
    { echo; echo "### Live snapshot (Jcode-style workspace)"; SAMPLES="$SAMPLES" python3 "$ROOT/scripts/snap-table.py" "$OUT/rk-console.log" "$OUT/linux.log" "$OUT/gvisor.log" "$OUT/fc.log"; } | tee -a "$OUT/table.md"
  fi
  if [[ "$FORKRSS_BENCH" == 1 ]]; then
    { echo; echo "### Fork latency vs RSS (fork_rss, identical static binary)"; python3 "$ROOT/scripts/forkrss-table.py" "$OUT/rk-console.log" "$OUT/linux.log" "$OUT/gvisor.log" "$OUT/fc.log"; } | tee -a "$OUT/table.md"
  fi
fi
exit $rc
