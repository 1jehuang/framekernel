#!/usr/bin/env bash
# Firecracker baseline on the same .metal type as aws-linux-baseline.sh: stock
# AL2023 host, pinned Firecracker release + Firecracker CI guest kernel,
# 1 vCPU / FC_MEM_MIB microVM whose ext4 rootfs is built from the SAME rootfs
# tar, scripts/baseline-runner as PID 1 (same workloads, fresh /workspace per
# sample, 1 warm-up + SAMPLES). VMM pinned to one host CPU. Output:
# [fc-bench] per-sample and [bench-summary] lines. TTL guard + self-terminate;
# run scripts/aws-reap.sh afterwards. DRY_RUN=1 builds the data image only.
FC_VERSION="${FC_VERSION:-v1.18.0}"
FC_KERNEL_KEY="${FC_KERNEL_KEY:-firecracker-ci/v1.15/x86_64/vmlinux-6.1.155}"
FC_MEM_MIB="${FC_MEM_MIB:-8192}"
NAME=fc-baseline
source "$(dirname "${BASH_SOURCE[0]}")/aws-baseline-common.sh"
RUN_SCRIPT=$(cat "$ROOT/scripts/baseline-fc-run.sh")
INSTANCE_SETUP="mkdir -p /opt/fc && cd /opt/fc
curl -fsSL https://github.com/firecracker-microvm/firecracker/releases/download/$FC_VERSION/firecracker-$FC_VERSION-x86_64.tgz | tar xz
cp release-$FC_VERSION-x86_64/firecracker-$FC_VERSION-x86_64 firecracker
curl -fsSL -o vmlinux https://s3.amazonaws.com/spec.ccfc.min/$FC_KERNEL_KEY
mkdir -p /rk0 && { tail -c +51201 \"\$DEV\" | tar -x -C /rk0 2>/dev/null || true; }
cat > /root/fc.sh <<'FCS'
$RUN_SCRIPT
FCS
FC_WORKDIR=/opt/fc bash /root/fc.sh /rk0 \$RUNNER /opt/fc/firecracker /opt/fc/vmlinux \$SAMPLES $FC_MEM_MIB
# Live-snapshot bench, only in a SNAP_BENCH=1 rootfs (scripts/snap-bench-instance.sh).
[ -f /rk0/opt/snap/run.sh ] && BENCH_CPU=2 bash /rk0/opt/snap/run.sh fc /rk0 --fc /opt/fc/firecracker --vmlinux /opt/fc/vmlinux"
baseline_launch
