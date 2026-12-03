#!/usr/bin/env bash
# Stage an offline Cargo workspace with a local proc-macro crate. The guest
# rustc must link the proc-macro as a shared object (through /bin/lld-wrap),
# then dlopen it while expanding the main crate, which is what serde_derive and
# friends need in the Jcode build. Registered as
# /workspace/acceptance.d/35-cargo-proc-macro (crates/kernel/src/scripted.rs).
set -euo pipefail
if [[ $# != 1 || ! -d "$1" ]]; then
  echo "usage: $0 STAGE (existing root directory)" >&2
  exit 2
fi
STAGE="$(cd "$1" && pwd)"
FIX="$STAGE/workspace/cargo-pm-fixture"
ACC="$STAGE/workspace/acceptance.d"
rm -rf "$FIX"
mkdir -p "$FIX"/{.cargo,src,pmac/src} "$ACC"
cat > "$FIX/Cargo.toml" <<'EOF'
[package]
name = "pmapp"
version = "0.1.0"
edition = "2021"

[workspace]
members = ["pmac"]

[dependencies]
pmac = { path = "pmac" }

[profile.dev]
incremental = false
EOF
cat > "$FIX/pmac/Cargo.toml" <<'EOF'
[package]
name = "pmac"
version = "0.1.0"
edition = "2021"

[lib]
proc-macro = true
EOF
cat > "$FIX/pmac/src/lib.rs" <<'EOF'
use proc_macro::TokenStream;

/// `#[derive(Describe)]` emits `fn describe() -> &'static str` naming the type.
#[proc_macro_derive(Describe)]
pub fn derive_describe(input: TokenStream) -> TokenStream {
    let mut it = input.into_iter().map(|t| t.to_string());
    let name = it
        .by_ref()
        .skip_while(|t| t != "struct" && t != "enum")
        .nth(1)
        .expect("type name");
    format!("impl {name} {{ pub fn describe() -> &'static str {{ \"derived {name}\" }} }}")
        .parse()
        .unwrap()
}
EOF
cat > "$FIX/src/main.rs" <<'EOF'
#[derive(pmac::Describe)]
struct Widget;

fn main() {
    std::fs::write("/workspace/cargo-pm-result.txt", format!("{}\n", Widget::describe())).unwrap();
}
EOF
(cd "$FIX" && cargo generate-lockfile --offline --quiet)
cat > "$FIX/.cargo/config.toml" <<'EOF'
[build]
rustc = "/bin/rustc"
target-dir = "/workspace/cargo-pm-target"
jobs = 1
rustflags = [
    "--sysroot=/usr",
    "-C", "linker=/bin/lld-wrap",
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
printf '%s\n' /workspace/cargo-pm-fixture /bin/cargo run --offline --locked --frozen --jobs 1 \
  > "$ACC/35-cargo-proc-macro.run"
printf '%s\n' /workspace/cargo-pm-result.txt /workspace/cargo-pm-result.expected \
  > "$ACC/35-cargo-proc-macro.check"
printf 'derived Widget\n' > "$STAGE/workspace/cargo-pm-result.expected"
echo "Staged offline proc-macro cargo fixture in $FIX"
