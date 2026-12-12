#!/usr/bin/env bash
# Cross-compiled Linux ABI acceptance fixtures, not a hosted project build.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Build the real rustc x86_64-unknown-linux-musl Ring 3 usertest ELF64 binaries (no_std + full std)
mkdir -p "$ROOT/target"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C relocation-model=pic -C link-self-contained=no \
  -C link-arg=-nostdlib -C link-arg=-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/hello.rs" -o "$ROOT/target/usertest-hello.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C relocation-model=pic -C link-self-contained=no \
  -C link-arg=-nostdlib -C link-arg=-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/syscall_hammer.rs" -o "$ROOT/target/usertest-syscall-hammer.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C relocation-model=pic -C link-self-contained=no \
  -C link-arg=-nostdlib -C link-arg=-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/gs_base.rs" -o "$ROOT/target/usertest-gs-base.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C relocation-model=pic -C link-self-contained=no \
  -C link-arg=-nostdlib -C link-arg=-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/db_entry.rs" -o "$ROOT/target/usertest-db-entry.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C strip=symbols -C target-feature=+crt-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/std_hello.rs" -o "$ROOT/target/usertest-std.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C strip=symbols -C target-feature=+crt-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/mini_sh.rs" -o "$ROOT/target/usertest-mini-sh.elf"

