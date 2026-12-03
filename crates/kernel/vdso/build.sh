#!/bin/sh
# Regenerate vdso.so (checked in so kernel builds need no assembler/linker).
set -eu
cd "$(dirname "$0")"
as --64 -o vdso.o vdso.S
ld -shared -soname=linux-vdso.so.1 --hash-style=both -Bsymbolic -z max-page-size=4096 \
   -z noexecstack --build-id=none --no-undefined -T vdso.lds -o vdso.so vdso.o
strip --strip-all -R .comment vdso.so 2>/dev/null || true
rm -f vdso.o
