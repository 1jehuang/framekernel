#!/usr/bin/env bash
# Pack real `rustc` + its shared libraries (librustc_driver, libLLVM, glibc, ld-linux)
# into a POSIX USTAR tar rootfs at target/rustc-rootfs.tar for Ring 3 execution.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$ROOT/target/rustc-rootfs"
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib64" "$STAGE/usr/lib" "$STAGE/lib"

RUSTC_BIN="$(rustup which rustc)"
cp -L "$RUSTC_BIN" "$STAGE/bin/rustc"
cp -L /lib64/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"

# Copy every shared library required by rustc into /usr/lib (and /lib for $ORIGIN/../lib).
for lib in $(ldd "$RUSTC_BIN" | awk '/=>/ {print $3}'); do
  base="$(basename "$lib")"
  cp -L "$lib" "$STAGE/usr/lib/$base"
done

tar --format=ustar -C "$STAGE" -cf "$ROOT/target/rustc-rootfs.tar" bin lib64 usr
ls -lh "$ROOT/target/rustc-rootfs.tar"
