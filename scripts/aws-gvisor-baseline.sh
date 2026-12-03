#!/usr/bin/env bash
# gVisor baseline on the same .metal type as aws-linux-baseline.sh: stock
# AL2023, pinned runsc release, the SAME rootfs tar and workloads
# (scripts/baseline-runner: fixed workloads + every acceptance.d/*.run, fresh
# /workspace per sample, 1 warm-up + SAMPLES), one CPU via taskset, once per
# platform (systrap, kvm; .metal exposes /dev/kvm). Output: [gvisor-*-bench]
# per-sample and [bench-summary] lines. TTL guard + self-terminate; run
# scripts/aws-reap.sh afterwards. DRY_RUN=1 builds the data image only.
GVISOR_RELEASE="${GVISOR_RELEASE:-20261116.0}"
PLATFORMS="${GVISOR_PLATFORMS:-systrap kvm}"
NAME=gvisor-baseline
source "$(dirname "${BASH_SOURCE[0]}")/aws-baseline-common.sh"
RUN_SCRIPT=$(cat "$ROOT/scripts/baseline-gvisor-run.sh")
INSTANCE_SETUP="U=https://storage.googleapis.com/gvisor/releases/release/$GVISOR_RELEASE/x86_64
mkdir -p /opt/gvisor && cd /opt/gvisor
curl -fsSLO \$U/gvisor.tar.bz2 && curl -fsSLO \$U/gvisor.tar.bz2.sha512 && sha512sum -c gvisor.tar.bz2.sha512 && tar -xjf gvisor.tar.bz2
mkdir -p /rk0 && { tail -c +51201 \"\$DEV\" | tar -x -C /rk0 2>/dev/null || true; }
cat > /root/gv.sh <<'GV'
$RUN_SCRIPT
GV
bash /root/gv.sh /rk0 \$RUNNER /opt/gvisor/runsc \$SAMPLES \"$PLATFORMS\"
# Live-snapshot bench, only in a SNAP_BENCH=1 rootfs (scripts/snap-bench-instance.sh).
for p in $PLATFORMS; do [ -f /rk0/opt/snap/run.sh ] && bash /rk0/opt/snap/run.sh gvisor /rk0 --runsc /opt/gvisor/runsc --platform \$p; done"
baseline_launch
