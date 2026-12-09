#!/usr/bin/env bash
# Build the guest and compile its quota fixture from the same tracked revision.
set -euo pipefail
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
if [[ -n ${PEER_WORKER_BIN:-} ]]; then
    PEER_WORKER_BIN=$(realpath -e "$PEER_WORKER_BIN")
    export PEER_WORKER_BIN
fi
mkdir -p target
run=$(mktemp -d "$PWD/target/quota-peer-revision.XXXXXXXX")
printf '%s\n' "$rev" > "$run/revision"
echo "quota-peer revision: $rev in $run"
mkdir "$run/src"
git archive "$rev" | tar -xC "$run/src"
cd "$run/src"
scripts/build-usertests.sh
export CARGO_TARGET_DIR="$PWD/target"
RK_REQUIRE_IOMMU=0 rustup run stable cargo build --release --features xboot-principal -p boot-uefi --target x86_64-unknown-uefi
PEER_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi" bash scripts/run-qemu-quota-peer.sh
