#!/usr/bin/env bash
# Pack a real dynamically linked glibc ELF64 + ld-linux-x86-64.so.2 + libc.so.6
# into a POSIX USTAR tar rootfs image at target/dyn-rootfs.tar.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE="$ROOT/target/dyn-rootfs"
rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/lib64" "$STAGE/lib" "$STAGE/usr/lib"

cat <<'EOF' > "$ROOT/target/dyn_hello.c"
#include <stdio.h>
int main(void) {
    puts("[glibc-dyn] hello from REAL dynamically linked glibc ELF64 in Ring 3!");
    return 0;
}
EOF
cc -O2 "$ROOT/target/dyn_hello.c" -o "$STAGE/bin/dyn_hello"
# Hostile two-tenant fixture (default run-qemu gate).
cc -O2 -Wall -Werror "$ROOT/crates/usertest/tenant_hostile.c" -o "$STAGE/bin/tenant_hostile"
cp -L /lib64/ld-linux-x86-64.so.2 "$STAGE/lib64/ld-linux-x86-64.so.2"
cp -L /usr/lib/libc.so.6 "$STAGE/usr/lib/libc.so.6"

tar --format=ustar -C "$STAGE" -cf "$ROOT/target/dyn-rootfs.tar" bin lib64 usr
# M-lazy-1: prepend the .rk-index member (boot mounts from it alone).
python3 "$ROOT/scripts/rk-tar-index.py" "$ROOT/target/dyn-rootfs.tar"
ls -lh "$ROOT/target/dyn-rootfs.tar"
