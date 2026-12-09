#!/usr/bin/env bash
# Build from tracked files only. Never borrow the shared checkout's default EFI.
set -euo pipefail
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
mkdir -p target
run=$(mktemp -d "$PWD/target/thaw-billing-revision.XXXXXXXX")
echo "thaw-billing revision: $rev in $run"
mkdir "$run/src"
printf '%s\n' "$rev" > "$run/revision"
git archive "$rev" | tar -xf - -C "$run/src"
cd "$run/src"
scripts/build-usertests.sh
export CARGO_TARGET_DIR="$PWD/target"
RK_REQUIRE_IOMMU=0 rustup run stable cargo build --release --features xboot-principal -p boot-uefi --target x86_64-unknown-uefi
BILLING_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi" scripts/run-qemu-thaw-billing.sh
