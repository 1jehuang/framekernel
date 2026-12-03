#!/usr/bin/env bash
# Offline `cargo test` against a real vendored crates.io dependency set
# (libc with its build script, cfg-if, itoa, memchr) plus a local build script
# that generates code. Vendored from the host's Cargo cache with
# `cargo vendor --offline`, so staging never touches the network. Driven by
# /workspace/acceptance.d (crates/kernel/src/scripted.rs).
set -euo pipefail
if [[ $# != 1 || ! -d "$1" ]]; then
  echo "usage: $0 STAGE (existing root directory)" >&2
  exit 2
fi
STAGE="$(cd "$1" && pwd)"
FIX="$STAGE/workspace/cargo-vendor-fixture"
ACC="$STAGE/workspace/acceptance.d"
rm -rf "$FIX"
mkdir -p "$FIX"/{.cargo,src,tests} "$ACC"
cat > "$FIX/Cargo.toml" <<'EOF'
[package]
name = "vapp"
version = "0.1.0"
edition = "2021"
build = "build.rs"

[lib]
doctest = false

[workspace]

[dependencies]
libc = "=0.2.191"
itoa = "=1.0.19"
memchr = "=2.8.3"
cfg-if = "=1.0.5"

[profile.dev]
incremental = false
EOF
cat > "$FIX/build.rs" <<'EOF'
fn main() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let target = std::env::var("TARGET").unwrap();
    std::fs::write(out.join("gen.rs"), format!("pub const TARGET: &str = {target:?};\n")).unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
EOF
cat > "$FIX/src/lib.rs" <<'EOF'
include!(concat!(env!("OUT_DIR"), "/gen.rs"));

cfg_if::cfg_if! {
    if #[cfg(target_os = "linux")] {
        pub const OS: &str = "linux";
    } else {
        pub const OS: &str = "other";
    }
}

/// Format `n` with itoa and locate every comma-free digit '7' with memchr.
pub fn sevens(n: u64) -> usize {
    let mut buf = itoa::Buffer::new();
    memchr::memchr_iter(b'7', buf.format(n).as_bytes()).count()
}

pub fn pid() -> i32 {
    // SAFETY: getpid has no preconditions.
    unsafe { libc::getpid() }
}

#[cfg(test)]
mod tests {
    #[test]
    fn counts_sevens() {
        assert_eq!(super::sevens(7_177_070_007), 5);
    }

    #[test]
    fn generated_target() {
        assert_eq!(super::TARGET, "x86_64-unknown-linux-gnu");
        assert_eq!(super::OS, "linux");
    }

    #[test]
    fn libc_pid() {
        assert!(super::pid() > 0);
    }
}
EOF
cat > "$FIX/tests/integration.rs" <<'EOF'
#[test]
fn writes_result() {
    let s = vapp::sevens(777);
    let pid_ok = vapp::pid() > 0;
    std::fs::write(
        "/workspace/cargo-vendor-result.txt",
        format!("vendored sevens={s} os={} pid_ok={pid_ok}\n", vapp::OS),
    )
    .unwrap();
}
EOF
# Lock + vendor on the host from the local Cargo cache. A fresh host (e.g. a
# replacement cloud-qemu runner with an empty registry volume) lacks the pinned
# crates: fill the cache once with an online fetch, unless offline is forced.
(
  cd "$FIX"
  if ! cargo generate-lockfile --offline --quiet 2>/dev/null; then
    [[ "${CARGO_NET_OFFLINE:-}" == true ]] && { echo "stage-cargo-vendor-fixture: pinned crates not in Cargo cache and CARGO_NET_OFFLINE=true" >&2; exit 1; }
    echo "stage-cargo-vendor-fixture: priming Cargo cache (one-time network fetch)" >&2
    cargo generate-lockfile --quiet
    cargo fetch --locked --quiet
  fi
  cargo vendor --offline --locked --versioned-dirs --quiet vendor > /dev/null
)
cat > "$FIX/.cargo/config.toml" <<'EOF'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"

[build]
rustc = "/bin/rustc"
target-dir = "/workspace/cargo-vendor-target"
jobs = 1
rustflags = [
    "--sysroot=/usr",
    "-C", "linker=/bin/ld.lld",
    "-C", "linker-flavor=ld.lld",
    "-C", "relocation-model=pic",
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
printf '%s\n' /workspace/cargo-vendor-fixture /bin/cargo test --offline --locked --frozen --jobs 1 \
  -- --test-threads=1 > "$ACC/30-cargo-vendor-test.run"
printf '%s\n' /workspace/cargo-vendor-result.txt /workspace/cargo-vendor-result.expected \
  > "$ACC/30-cargo-vendor-test.check"
printf 'vendored sevens=3 os=linux pid_ok=true\n' > "$STAGE/workspace/cargo-vendor-result.expected"
echo "Staged vendored-registry cargo test fixture in $FIX ($(ls "$FIX/vendor" | tr '\n' ' '))"
