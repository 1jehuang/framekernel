#!/usr/bin/env bash
# Cloud-runner job for c8a-combined.sh phase 1: the 4-way input build with the
# Jcode acceptance workload staged into the rootfs (from-source build +
# exec-worker smoke). BIOS_FEATURES comes from the caller (jcode-workload).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export JCODE_INPUT_STAGE="${JCODE_INPUT_STAGE:-/srv/rk/guppy/jstage}"
unset JCODE_PREBUILT
exec "$ROOT/scripts/build-4way-inputs-job.sh"
