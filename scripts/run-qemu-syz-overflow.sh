#!/usr/bin/env bash
# syzkaller campaign against a kernel built with overflow-checks on in the
# release profile, so an arithmetic overflow reachable from a syscall argument
# panics (and is reported as a crash) instead of silently wrapping.
# Cloud runner: scripts/cloud-qemu.sh scripts/run-qemu-syz-overflow.sh [batches] [per-batch] [first-seed]
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
exec "$(dirname "${BASH_SOURCE[0]}")/run-qemu-syz.sh" "$@"
