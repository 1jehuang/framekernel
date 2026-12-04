#!/usr/bin/env bash
# Stage an offline Cargo package whose build script does what the `tempfile`
# crate (used by cc, openssl-src, prost-build, ...) does under $TMPDIR:
# O_EXCL random names, a temp dir tree, unlink-while-open, renameat2
# RENAME_NOREPLACE persist (persist_noclobber), link+unlink fallback, and
# rename-over persist into OUT_DIR. The binary then reads what the build
# script generated. Registered as /workspace/acceptance.d/36-cargo-tempfile.
set -euo pipefail
if [[ $# != 1 || ! -d "$1" ]]; then
  echo "usage: $0 STAGE (existing root directory)" >&2
  exit 2
fi
STAGE="$(cd "$1" && pwd)"
FIX="$STAGE/workspace/cargo-tmp-fixture"
ACC="$STAGE/workspace/acceptance.d"
rm -rf "$FIX"
mkdir -p "$FIX"/{.cargo,src} "$ACC"
cat > "$FIX/Cargo.toml" <<'EOF'
[package]
name = "tmpapp"
version = "0.1.0"
edition = "2021"
build = "build.rs"

[workspace]

[profile.dev]
incremental = false
EOF
cp "$(dirname "$0")/../crates/usertest/cargo_tempfile_build.rs" "$FIX/build.rs"
cat > "$FIX/src/main.rs" <<'EOF'
include!(concat!(env!("OUT_DIR"), "/gen.rs"));

fn main() {
    std::fs::write("/workspace/cargo-tmp-result.txt", format!("{GEN}\n")).unwrap();
}
EOF
(cd "$FIX" && cargo generate-lockfile --offline --quiet)
cat > "$FIX/.cargo/config.toml" <<'EOF'
[build]
rustc = "/bin/rustc"
target-dir = "/workspace/cargo-tmp-target"
jobs = 1
rustflags = [
    "--sysroot=/usr",
    "-C", "linker=/bin/ld.lld",
    "-C", "linker-flavor=ld.lld",
    "-C", "relocation-model=pic",
    "-C", "panic=abort",
    "-L", "native=/usr/lib",
    "-C", "link-arg=-pie",
    "-C", "link-arg=--no-mmap-output-file",
    "-C", "link-arg=--sysroot=/",
    "-C", "link-arg=--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
    "-C", "link-arg=/usr/lib/Scrt1.o",
    "-C", "link-arg=/usr/lib/crti.o",
    "-C", "link-arg=/usr/lib/crtbeginS.o",
    "-C", "link-arg=/usr/lib/crtendS.o",
    "-C", "link-arg=/usr/lib/crtn.o",
]

[net]
offline = true
EOF
printf '%s\n' /workspace/cargo-tmp-fixture /bin/cargo run --offline --locked --frozen --jobs 1 \
  > "$ACC/36-cargo-tempfile.run"
printf '%s\n' /workspace/cargo-tmp-result.txt /workspace/cargo-tmp-result.expected \
  > "$ACC/36-cargo-tempfile.check"
printf 'tempfile ok: 3 persisted, 0 leaked\n' > "$STAGE/workspace/cargo-tmp-result.expected"
echo "Staged offline tempfile cargo fixture in $FIX"
