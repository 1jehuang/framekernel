#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/qemu-cpu-args.sh"
unset QEMU_CPU QEMU_KVM
check() { local expected=$1; shift; select_qemu_cpu_args "$@"; [[ "$effective_accel:${CPU_ARGS[*]}" == "$expected" ]]; }
check 'kvm:-accel kvm' 1 -cpu host
check 'kvm:-accel kvm -cpu host' 1 -name probe-cpu
check 'tcg:' 1 -accel tcg,thread=single -cpu max
check 'kvm:' 1 -accel kvm -cpu host
QEMU_KVM=0 check 'tcg:' 1 -cpu max
check 'tcg:-cpu qemu64,+rdrand' 0
QEMU_KVM=0 check 'tcg:-cpu qemu64,+rdrand' 1
QEMU_CPU=max check 'tcg:-cpu max' 0
if select_qemu_cpu_args 1 -accel; then exit 1; fi
