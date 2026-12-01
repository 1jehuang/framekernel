#!/usr/bin/env bash
# Pack real `rustc` + its shared libraries (librustc_driver, libLLVM, glibc, ld-linux)
# into a POSIX USTAR tar rootfs at target/rustc-rootfs.tar for Ring 3 execution.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$ROOT/target/rustc-rootfs"
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib64" "$STAGE/usr/lib" "$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib" "$STAGE/workspace"

RUSTC_BIN="$(rustup which rustc)"
CARGO_BIN="$(rustup which cargo)"
SYSROOT="$(rustc --print sysroot)"
cp -L "$RUSTC_BIN" "$STAGE/bin/rustc"
cp -L "$CARGO_BIN" "$STAGE/bin/cargo"
cp -L /lib64/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"
cp -L "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib"/libcore-*.rlib "$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcore.rlib"
cp -L "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib"/libcore-*.rmeta "$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcore.rmeta" 2>/dev/null || true
cp -L "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib"/libcompiler_builtins-*.rlib "$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcompiler_builtins.rlib" 2>/dev/null || true
cp -L "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib"/libcompiler_builtins-*.rmeta "$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib/libcompiler_builtins.rmeta" 2>/dev/null || true

cat <<'EOF' > "$STAGE/workspace/add.rs"
#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
EOF

# Copy every shared library required by rustc into /usr/lib.
for lib in $(ldd "$RUSTC_BIN" | awk '/=>/ {print $3}'); do
  base="$(basename "$lib")"
  cp -L "$lib" "$STAGE/usr/lib/$base"
done

tar --format=ustar -C "$STAGE" -cf "$ROOT/target/rustc-rootfs.tar" bin lib64 usr workspace
ls -lh "$ROOT/target/rustc-rootfs.tar"
