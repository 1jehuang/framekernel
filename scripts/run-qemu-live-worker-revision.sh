#!/usr/bin/env bash
# Build from tracked files only. Never borrow the shared checkout's default EFI.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PEER_WORKER_BIN:?set to the trusted prebuilt worker executable}"
worker=$(realpath -e "$PEER_WORKER_BIN")
LIVE_WORKER_SHA256=$(sha256sum < "$worker" | cut -d' ' -f1)
export LIVE_WORKER_SHA256
export GIT_NO_REPLACE_OBJECTS=1
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
mkdir -p target
run=$(mktemp -d "$PWD/target/live-worker-revision.XXXXXXXX")
echo "live-worker revision: $rev in $run"
mkdir "$run/src"
git archive "$rev" | tar -xf - -C "$run/src"
tree=$(git rev-parse "$rev^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$run/src"
printf '%s\n' "$rev" > "$run/revision"
printf '%s\n' "$tree" > "$run/source-tree"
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
# Explicit pilot only. Generate from this archive's Lake lockfile, never
# from the developer's mutable ~/form-lang or an inherited object bundle.
case "${LIVE_FORM_LEAF:-0}" in
  0) ;;
  1)
    export PATH="$PATH:$HOME/.elan/bin"
    export RK_FORM_LEAF_DIR="$run/form-objects"
    (cd proofs/lean
     lake build RkProofs.FormFrameBridge RkProofs.HandbackNative >/dev/null
     lake env lean --run EmitHandback.lean "$run/handback.bin"
     python3 ../../scripts/check-form-handback.py "$run/handback.bin"
     cd .lake/packages/form-lang
     git rev-parse HEAD > "$run/form-revision"
     bash scripts/x64-obj.sh "$RK_FORM_LEAF_DIR")
    features+=,hal/form-leaf
    ;;
  *) echo 'LIVE_FORM_LEAF must be 0 or 1' >&2; exit 2 ;;
esac
RK_REQUIRE_IOMMU=$require_iommu rustup run stable cargo build --release --features "$features" -p boot-uefi --target x86_64-unknown-uefi
export PEER_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi" PEER_WORKER_BIN="$worker"
LIVE_EFI_SHA256=$(sha256sum < "$PEER_EFI" | cut -d' ' -f1)
export LIVE_EFI_SHA256
printf '%s  boot-uefi.efi\n%s  jcode\n' "$LIVE_EFI_SHA256" "$LIVE_WORKER_SHA256" > "$run/selected.sha256"
if [[ ${LIVE_FORM_LEAF:-0} == 1 ]]; then
  python3 scripts/verify-form-leaf.py --objects "$RK_FORM_LEAF_DIR" --efi "$PEER_EFI"
  python3 scripts/check-form-handback.py "$run/handback.bin" --efi "$PEER_EFI"
fi
if [[ ${LIVE_TRANSPORT:-internal} == host ]]; then
  python3 scripts/verify-uefi-stack-lean.py "$PEER_EFI"
  python3 scripts/linked-inventory.py "$PEER_EFI" "$(dirname "$PEER_EFI")/boot_uefi.pdb" \
    --output "$run/linked-inventory.json"
  python3 scripts/verify-entry-asm.py --with-usercopy "$PEER_EFI" "$(dirname "$PEER_EFI")/boot_uefi.pdb"
fi
scripts/run-qemu-live-worker.sh
