#!/usr/bin/env bash
# In-host Firecracker baseline: boot a 1-vCPU microVM (stock Firecracker CI
# guest kernel) whose rootfs is an ext4 image of the same rootfs tar, with
# rk-bench-runner as PID 1. The VMM is pinned to one host CPU (taskset).
# usage: baseline-fc-run.sh ROOTFS_DIR RUNNER FIRECRACKER VMLINUX SAMPLES [MEM_MIB]
set -euo pipefail
RFS=$(realpath "$1"); RUNNER=$2; FC=$3; VMLINUX=$(realpath "$4"); SAMPLES=$5; MEM=${6:-8192}
CPU=${BENCH_CPU:-2}; W=${FC_WORKDIR:-$(mktemp -d)}
install -m755 "$RUNNER" "$RFS/rk-bench-runner"
mkdir -p "$RFS/proc" "$RFS/dev" "$RFS/tmp"
# Room for the pristine workspace plus one fresh copy and build outputs.
SZ=$(( $(du -sm "$RFS" | cut -f1) * 2 + 4096 ))
rm -f "$W/rootfs.ext4"; truncate -s "${SZ}M" "$W/rootfs.ext4"
mkfs.ext4 -q -F -d "$RFS" "$W/rootfs.ext4"
cat > "$W/vm.json" <<J
{"boot-source":{"kernel_image_path":"$VMLINUX","boot_args":"console=ttyS0 quiet reboot=k panic=1 pci=off root=/dev/vda rw init=/rk-bench-runner -- fc-bench $SAMPLES --init"},
 "drives":[{"drive_id":"rootfs","path_on_host":"$W/rootfs.ext4","is_root_device":true,"is_read_only":false}],
 "machine-config":{"vcpu_count":1,"mem_size_mib":$MEM}}
J
echo "[fc-bench] firecracker $("$FC" --version | head -1) kernel=$(basename "$VMLINUX") vcpu=1 mem=${MEM}MiB taskset -c $CPU"
taskset -c "$CPU" "$FC" --no-api --config-file "$W/vm.json" </dev/null 2>&1 | tr -d '\r' | grep --line-buffered "\[fc-bench\]" || true
rm -f "$W/rootfs.ext4"
