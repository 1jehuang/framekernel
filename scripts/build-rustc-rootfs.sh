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
# Copy core + std sysroot rlibs/rmetas with short names (<100B for USTAR).
LIBDIR="$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/lib"
DSTLIB="$STAGE/usr/lib/rustlib/x86_64-unknown-linux-gnu/lib"
for crate in core compiler_builtins alloc std panic_unwind panic_abort unwind libc hashbrown cfg_if rustc_demangle std_detect object memchr addr2line gimli adler2 miniz_oxide rustc_std_workspace_core rustc_std_workspace_alloc rustc_std_workspace_std; do
  for ext in rlib rmeta; do
    f=$(ls "$LIBDIR"/lib${crate}-*.${ext} 2>/dev/null | head -n1 || true)
    [[ -n "$f" ]] && cp -L "$f" "$DSTLIB/lib${crate}.${ext}"
  done
done

cat <<'EOF' > "$STAGE/workspace/std_bench.rs"
use std::collections::HashMap;

#[unsafe(no_mangle)]
pub fn run_std_bench(n: usize) -> usize {
    let mut map: HashMap<String, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let key = format!("tenant-{}", i % 8);
        map.entry(key).or_default().push(i * i);
    }
    let total: usize = map.values().map(|v| v.iter().sum::<usize>()).sum();
    println!("std_bench total={}", total);
    total
}
EOF

cat <<'EOF' > "$STAGE/workspace/add.rs"
#![no_std]
#[unsafe(no_mangle)]
pub extern "C" fn add(a: i32, b: i32) -> i32 { a + b }

pub trait Hasher {
    fn write_u64(&mut self, v: u64);
    fn finish(&self) -> u64;
}

pub struct Fnv1a(u64);
impl Fnv1a {
    pub const fn new() -> Self { Self(0xcbf2_9ce4_8422_2325) }
}
impl Hasher for Fnv1a {
    fn write_u64(&mut self, v: u64) {
        let mut x = v;
        let mut i = 0;
        while i < 8 {
            self.0 ^= x & 0xff;
            self.0 = self.0.wrapping_mul(0x1000_0000_01b3);
            x >>= 8;
            i += 1;
        }
    }
    fn finish(&self) -> u64 { self.0 }
}

pub fn sort_slice<T: Ord>(a: &mut [T]) {
    let n = a.len();
    let mut i = 1;
    while i < n {
        let mut j = i;
        while j > 0 && a[j - 1] > a[j] {
            a.swap(j - 1, j);
            j -= 1;
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bench_kernel_workload(seed: u64) -> u64 {
    let mut buf = [0u64; 32];
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut i = 0;
    while i < 32 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        buf[i] = s;
        i += 1;
    }
    sort_slice(&mut buf);
    let mut h = Fnv1a::new();
    for &v in &buf {
        h.write_u64(v);
    }
    h.finish()
}
EOF

# Copy every shared library required by rustc into /usr/lib.
for lib in $(ldd "$RUSTC_BIN" | awk '/=>/ {print $3}'); do
  base="$(basename "$lib")"
  cp -L "$lib" "$STAGE/usr/lib/$base"
done

tar --format=ustar -C "$STAGE" -cf "$ROOT/target/rustc-rootfs.tar" bin lib64 usr workspace
ls -lh "$ROOT/target/rustc-rootfs.tar"
