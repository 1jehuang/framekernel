#!/usr/bin/env bash
# Build from tracked files only. Never borrow the shared checkout's default EFI.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PEER_WORKER_BIN:?set to the trusted prebuilt worker executable}"
worker=$(realpath -e "$PEER_WORKER_BIN")
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
mkdir -p target
run=$(mktemp -d "$PWD/target/live-worker-revision.XXXXXXXX")
echo "live-worker revision: $rev in $run"
mkdir "$run/src"
printf '%s\n' "$rev" > "$run/revision"
git archive "$rev" | tar -xf - -C "$run/src"
cd "$run/src"
scripts/build-usertests.sh
export CARGO_TARGET_DIR="$PWD/target"
features=xboot-principal
[[ ${LIVE_TRANSPORT:-internal} != footprint ]] || features=retained-probe
require_iommu=0
if [[ ${LIVE_TRANSPORT:-internal} == host ]]; then
  features=host-worker-probe
  require_iommu=1
fi
RK_REQUIRE_IOMMU=$require_iommu rustup run stable cargo build --release --features "$features" -p boot-uefi --target x86_64-unknown-uefi
export PEER_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi" PEER_WORKER_BIN="$worker"
if [[ ${LIVE_TRANSPORT:-internal} == host ]]; then
  python3 scripts/linked-inventory.py "$PEER_EFI" "$(dirname "$PEER_EFI")/boot_uefi.pdb" \
    --output "$run/linked-inventory.json"
fi
scripts/run-qemu-live-worker.sh
