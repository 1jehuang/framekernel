#!/usr/bin/env bash
# Prepare identical offline build inputs for both systems. Does not time a build.
set -euo pipefail
if [[ $# != 2 ]]; then echo "usage: $0 JCODE_GIT_CHECKOUT NEW_OUTPUT_DIRECTORY" >&2; exit 2; fi
repo=$(realpath "$1")
here=$(cd "$(dirname "$0")" && pwd)
rev=a644a30ea54c4f41955623905aa0b9400eb00a81
lock=bf2c9d2e06ad07ebff2e0136664dd10400735516e9d97f1afb2689f329134973
git -C "$repo" cat-file -e "$rev^{commit}"
mkdir -- "$2" # Never overwrite an existing workload.
out=$(realpath "$2")
mkdir "$out/source" "$out/empty-home"
git -C "$repo" archive "$rev" | tar -x -C "$out/source"
cd "$out/source"
# Backport Jcode f21cea829 and 70b38ad08 (hook group + explicit waiter) to this locked
# workload. Both Linux and guest consume these exact patched source bytes.
patch --batch --fuzz=0 -p1 < "$here/patches/jcode-a644a30-hook-reap.patch"
printf '%s  Cargo.lock\n' "$lock" | sha256sum --check
cargo_bin=$(rustup which cargo)
rustc_bin=$(rustup which rustc)
"$cargo_bin" vendor --offline --locked --versioned-dirs ../dependencies >> .cargo/config.toml
CARGO_HOME="$out/empty-home" RUSTC="$rustc_bin" RUSTC_WRAPPER='' "$cargo_bin" metadata --offline --locked --filter-platform x86_64-unknown-linux-gnu --format-version 1 > "$out/metadata.json"
printf 'source=%s\nlock_sha256=%s\n' "$rev" "$lock" > "$out/input-manifest"
printf 'hook_patch_sha256=%s\n' "$(sha256sum "$here/patches/jcode-a644a30-hook-reap.patch" | cut -d' ' -f1)" >> "$out/input-manifest"
"$rustc_bin" -vV >> "$out/input-manifest"
"$cargo_bin" -V >> "$out/input-manifest"
printf 'Verified offline metadata. No build or timing performed.\n'
