#!/usr/bin/env bash
# Pack real `rustc` + its shared libraries (librustc_driver, libLLVM, glibc, ld-linux)
# into a POSIX USTAR tar rootfs at target/rustc-rootfs.tar for Ring 3 execution.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Override only for isolated fixture runs, never share a QEMU build directory.
STAGE="${RUSTC_ROOTFS_STAGE:-$ROOT/target/rustc-rootfs}"
ARCHIVE="${RUSTC_ROOTFS_ARCHIVE:-$ROOT/target/rustc-rootfs.tar}"
VALIDATE_HOST=false
case "${1:-}" in
  --validate-host) VALIDATE_HOST=true ;;
  "") ;;
  *) echo "usage: $0 [--validate-host]" >&2; exit 2 ;;
esac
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
for crate in core compiler_builtins alloc std panic_unwind panic_abort unwind libc hashbrown cfg_if rustc_demangle std_detect object memchr addr2line gimli adler2 miniz_oxide rustc_std_workspace_core rustc_std_workspace_alloc rustc_std_workspace_std test getopts proc_macro rustc_literal_escaper; do
  for ext in rlib rmeta; do
    f=$(ls "$LIBDIR"/lib${crate}-*.${ext} 2>/dev/null | head -n1 || true)
    [[ -n "$f" ]] && cp -L "$f" "$DSTLIB/lib${crate}.${ext}"
  done
done

# Prefer the distro ELF linker over Swift's large multi-call binary.
LINKER="${RUSTC_ROOTFS_LINKER:-/usr/bin/ld.lld}"
[[ -x "$LINKER" ]] || LINKER="$(command -v ld.lld)"
cp -L "$LINKER" "$STAGE/bin/ld.lld"

# ldd lists the transitive dynamic closure. Fail on unresolved dependencies.
copy_shared_deps() {
  local binary="$1" deps lib
  deps="$(ldd "$binary")"
  if [[ "$deps" == *"not found"* ]]; then
    printf '%s\n' "$deps" >&2
    return 1
  fi
  while IFS= read -r lib; do
    [[ -n "$lib" ]] || continue
    cp -L "$lib" "$STAGE/usr/lib/$(basename "$lib")"
  done < <(printf '%s\n' "$deps" | awk '/=> \// {print $3}')
}
copy_shared_deps "$LINKER"
copy_shared_deps "$RUSTC_BIN"
copy_shared_deps "$CARGO_BIN"
cp -L /lib64/ld-linux-x86-64.so.2 "$STAGE/usr/lib/ld-linux-x86-64.so.2"

# Host-built standalone std fixture, not a project build or Cargo acceptance.
cat <<'EOF' > "$STAGE/workspace/spawn_probe.rs"
fn main() {
    let output = std::process::Command::new("/bin/cargo")
        .arg("--version")
        .output()
        .expect("capture cargo version");
    assert!(output.status.success(), "cargo failed: {:?}", output);
    let stdout = String::from_utf8(output.stdout).expect("cargo stdout is UTF-8");
    assert!(stdout.contains("cargo"), "unexpected cargo stdout: {stdout:?}");
    println!("spawn_probe captured: {}", stdout.trim_end());
}
EOF
"$RUSTC_BIN" --edition=2021 "$STAGE/workspace/spawn_probe.rs" \
  -C panic=abort -C linker=/usr/bin/gcc -o "$STAGE/bin/spawn_probe"
copy_shared_deps "$STAGE/bin/spawn_probe"
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/concurrency.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/concurrency_probe"
copy_shared_deps "$STAGE/bin/concurrency_probe"
# Scheduler probe: run directly by the kernel (scheduler acceptance marker).
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/sched_probe.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/sched_probe"
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/realloc_probe.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/realloc_probe"
copy_shared_deps "$STAGE/bin/realloc_probe"
# 43-timed-waits (timed_waits.rs) is retired: it asserted non-Linux semantics.
# Its Linux-exact successor is a new workload id, 44-timed-waits-linux.
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/timed_waits_linux.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/timed_waits_linux"
copy_shared_deps "$STAGE/bin/timed_waits_linux"
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/lld_wrap.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/lld-wrap"
copy_shared_deps "$STAGE/bin/lld-wrap"
# The Jcode build links proc-macros through lld-wrap, which execve()s in place.
mkdir -p "$STAGE/workspace/acceptance.d"
printf '%s\n' /workspace /bin/lld-wrap --version > "$STAGE/workspace/acceptance.d/45-lld-wrap.run"
printf '%s\n' /workspace /bin/realloc_probe > "$STAGE/workspace/acceptance.d/42-realloc.run"
printf '%s\n' /workspace /bin/timed_waits_linux > "$STAGE/workspace/acceptance.d/44-timed-waits-linux.run"
printf '%s\n' /workspace /bin/concurrency_probe /workspace/concurrency-result.txt \
  > "$STAGE/workspace/acceptance.d/40-concurrency.run"
printf '%s\n' /workspace/concurrency-result.txt /workspace/concurrency-result.expected \
  > "$STAGE/workspace/acceptance.d/40-concurrency.check"
printf 'threads joined=60 mutex=8000 atomic=8000 pingpong=100 chan=314850 pipe=PIPE OK fed=FED AFTER SPAWN echo_status=0 exit7=7 segv_signal=11\n' \
  > "$STAGE/workspace/concurrency-result.expected"
# Session root exits with blocked survivors: all must be killed and freed.
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/orphan_teardown.c" -o "$STAGE/bin/orphan_teardown"
copy_shared_deps "$STAGE/bin/orphan_teardown"
printf '%s\n' /workspace /bin/orphan_teardown > "$STAGE/workspace/acceptance.d/46-orphan-teardown.run"
# NAME.rkonly: rk-guest acceptance only. Its blocked survivors are reaped by the
# rk session-root teardown; baselines without a pid namespace would leak them
# (and hang gVisor/FC's piped-stderr runner), so baselines skip it.
: > "$STAGE/workspace/acceptance.d/46-orphan-teardown.rkonly"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/fork_private.c" -o "$STAGE/bin/fork_private"
copy_shared_deps "$STAGE/bin/fork_private"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/vfork_accept.c" -o "$STAGE/bin/vfork_accept"
copy_shared_deps "$STAGE/bin/vfork_accept"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/xstate_accept.c" -o "$STAGE/bin/xstate_accept"
copy_shared_deps "$STAGE/bin/xstate_accept"
gcc -nostdlib -static-pie -fPIE "$ROOT/crates/usertest/xstate_fresh.S" -o "$STAGE/bin/xstate_fresh"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/exec_nopie.c" -o "$STAGE/bin/exec_nopie"
copy_shared_deps "$STAGE/bin/exec_nopie"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/syscall_accept.c" -o "$STAGE/bin/syscall_accept"
copy_shared_deps "$STAGE/bin/syscall_accept"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/shared_fd_cursor.c" -o "$STAGE/bin/shared_fd_cursor"
printf '%s\n' /workspace /bin/shared_fd_cursor > "$STAGE/workspace/acceptance.d/46-shared-fd-cursor.run"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/proc_fd_display.c" -o "$STAGE/bin/proc_fd_display"
copy_shared_deps "$STAGE/bin/proc_fd_display"
printf '%s\n' /workspace /bin/proc_fd_display > "$STAGE/workspace/acceptance.d/46-proc-fd-display.run"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/memcg_accept.c" -o "$STAGE/bin/memcg_accept"
copy_shared_deps "$STAGE/bin/memcg_accept"
gcc -O2 -Wall -Werror -fPIE -pie -pthread "$ROOT/crates/usertest/cgroup_golden.c" -o "$STAGE/bin/cgroup_golden"
copy_shared_deps "$STAGE/bin/cgroup_golden"
# P1.2 mount namespaces: mount/umount2/pivot_root semantics + containment.
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/mount_accept.c" -o "$STAGE/bin/mount_accept"
copy_shared_deps "$STAGE/bin/mount_accept"
printf '%s\n' /workspace /bin/mount_accept > "$STAGE/workspace/acceptance.d/46-mount-ns.run"
# Keep the rooted-handle oracle independently attributable in guest serial logs.
printf '%s\n' /workspace /bin/syscall_accept --rooted-handle > "$STAGE/workspace/acceptance.d/46-rooted-handle.run"
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/proc_task_dirs.c" -o "$STAGE/bin/proc_task_dirs"
copy_shared_deps "$STAGE/bin/proc_task_dirs"
printf '%s\n' /workspace /bin/proc_task_dirs > "$STAGE/workspace/acceptance.d/46-proc-task-dirs.run"
# P1.2 gate: the real bwrap binary running justrust's exact canonical
# workspace mount (remote_agent.rs): bind cwd at a canonical path, chdir
# there, and prove Cargo.toml is visible.
mkdir -p "$STAGE/usr/bin" "$STAGE/workspace/bwproj" "$STAGE/work/canon"
if [[ ! -x /usr/bin/bwrap ]]; then
  # Cloud job containers predate the gate; Dockerfile now includes it.
  sudo pacman -S --noconfirm --needed bubblewrap >/dev/null
fi
cp -L /usr/bin/bwrap "$STAGE/usr/bin/bwrap"
cp -L /usr/bin/test "$STAGE/usr/bin/test"
copy_shared_deps /usr/bin/bwrap
copy_shared_deps /usr/bin/test
printf '[package]\nname = "bwproj"\n' > "$STAGE/workspace/bwproj/Cargo.toml"
printf '%s\n' /workspace/bwproj /usr/bin/bwrap --unshare-user --uid 0 --gid 0 \
  --dev-bind / / --bind /workspace/bwproj /work/canon --chdir /work/canon \
  -- /usr/bin/test -f Cargo.toml > "$STAGE/workspace/acceptance.d/47-bwrap.run"
# NAME.userns: needs unshare(CLONE_NEWUSER). The AL2023 loop runs these via
# nsenter into a pivot_root'ed namespace instead of chroot (a chrooted process,
# even root, gets EPERM). Other runners ignore the marker.
: > "$STAGE/workspace/acceptance.d/46-mount-ns.userns"
: > "$STAGE/workspace/acceptance.d/47-bwrap.userns"
# Live-snapshot workspace bench (snap_bench.c). Always staged; the run spec
# exists only with SNAP_BENCH=1 (4-way flag) and runs once per size (.once:
# the program samples internally, SNAP_SAMPLES freeze/thaw/fork rounds).
gcc -O2 -Wall -Werror -fPIE -pie "$ROOT/crates/usertest/snap_bench.c" -o "$STAGE/bin/snap_bench"
copy_shared_deps "$STAGE/bin/snap_bench"
if [[ "${SNAP_BENCH:-0}" == 1 ]]; then
  mkdir -p "$STAGE/workspace/acceptance.d"
  for mb in ${SNAP_SIZES:-100 2048}; do
    printf '%s\n' /workspace /bin/snap_bench rk "$mb" "${SNAP_RSS_MB:-64}" "${SNAP_SAMPLES:-30}" rk-snap \
      "/workspace/snapws$mb" > "$STAGE/workspace/acceptance.d/70-snap-${mb}m.run"
    : > "$STAGE/workspace/acceptance.d/70-snap-${mb}m.once"
  done
  # Matched host side for the baseline instances (FC / runsc / CRIU), same params.
  mkdir -p "$STAGE/opt/snap"
  install -m755 "$ROOT/scripts/snap-bench-host.py" "$STAGE/opt/snap/snap-bench-host.py"
  install -m755 "$ROOT/scripts/snap-bench-instance.sh" "$STAGE/opt/snap/run.sh"
  gcc -O2 -Wall -Werror -static "$ROOT/crates/usertest/snap_bench.c" -o "$STAGE/opt/snap/snap_bench.static"
  printf 'SNAP_SIZES="%s"\nSNAP_RSS_MB=%s\nSNAP_SAMPLES=%s\n' "${SNAP_SIZES:-100 2048}" \
    "${SNAP_RSS_MB:-64}" "${SNAP_SAMPLES:-30}" > "$STAGE/opt/snap/params"
fi
# Raw `syscall` getpid round-trip bench (getpid_bench.c, KPTI/PCID A/B).
# Always staged and run once (.once: it samples internally); ~0.1 s.
gcc -O2 -Wall -Werror -static "$ROOT/crates/usertest/getpid_bench.c" -o "$STAGE/bin/getpid_bench"
mkdir -p "$STAGE/workspace/acceptance.d"
printf '%s\n' /workspace /bin/getpid_bench "${GETPID_ITERS:-200000}" "${GETPID_SAMPLES:-15}" \
  > "$STAGE/workspace/acceptance.d/30-getpid.run"
: > "$STAGE/workspace/acceptance.d/30-getpid.once"
# RSS-scaled fork bench (fork_rss.c, FORKRSS_BENCH=1 4-way flag): ONE static
# binary run once per platform (.once: rk runs it like snap_bench; .raw: the
# baseline runners run it once and pass its FORKRSS lines through tagged).
if [[ "${FORKRSS_BENCH:-0}" == 1 ]]; then
  mkdir -p "$STAGE/workspace/acceptance.d"
  gcc -O2 -Wall -Werror -static "$ROOT/crates/usertest/fork_rss.c" -o "$STAGE/bin/fork_rss_bench"
  # shellcheck disable=SC2086
  printf '%s\n' /workspace /bin/fork_rss_bench "n=${FORKRSS_N:-30}" ${FORKRSS_SIZES:-64 512 2048} \
    > "$STAGE/workspace/acceptance.d/72-forkrss.run"
  : > "$STAGE/workspace/acceptance.d/72-forkrss.once"
  : > "$STAGE/workspace/acceptance.d/72-forkrss.raw"
fi
# NET_CURL=1 (run-qemu-net-curl.sh): the host's real curl, run in the guest
# against the host through the e1000 + AF_INET socket path.
if [[ -n "${NET_CURL:-}" ]]; then
  gcc -O2 -Wall -Wextra -Werror -static "$ROOT/crates/usertest/net_grant_thaw.c" -o "$STAGE/bin/net-grant-thaw"
  cp -L "$(command -v curl)" "$STAGE/bin/curl"
  copy_shared_deps "$STAGE/bin/curl"
fi
# NET_GIT=<dir> (run-qemu-net-git.sh): the host's git + its https remote
# helper, plus the fixture's URL and CA (<dir>/url, <dir>/ca.pem) that the
# kernel's `git clone https://` fixture reads from /workspace/net-git.
if [[ -n "${NET_GIT:-}" ]]; then
  GITCORE="$(git --exec-path)"
  mkdir -p "$STAGE$GITCORE" "$STAGE/workspace/net-git"
  cp -L "$(command -v git)" "$STAGE/bin/git"
  copy_shared_deps "$STAGE/bin/git"
  for t in git git-remote-https git-remote-http; do
    cp -L "$GITCORE/$t" "$STAGE$GITCORE/$t"
    copy_shared_deps "$STAGE$GITCORE/$t"
  done
  cp "$NET_GIT/url" "$NET_GIT/ca.pem" "$STAGE/workspace/net-git/"
fi
gcc -O2 -static -no-pie "$ROOT/crates/usertest/nopie_static.c" -o "$STAGE/bin/nopie_lo"
gcc -O2 -DNOSTDLIB -nostdlib -static -no-pie -fno-pic -mcmodel=large \
  -Wl,-Ttext-segment=0x9000000000 "$ROOT/crates/usertest/nopie_static.c" -o "$STAGE/bin/nopie_hi"

# Flatten GCC's native search directories into one explicit -Lnative directory.
# Keep GNU libc/libm linker scripts: --sysroot makes their absolute paths local
# to the image when performing the controlled host compatibility fixture.
for name in crt1.o Scrt1.o crti.o crtn.o crtbegin.o crtend.o crtbeginS.o crtendS.o \
  libc.so libc.so.6 libc.a libc_nonshared.a libm.so libm.so.6 libm.a \
  libmvec.so libmvec.so.1 libmvec.a libpthread.so.0 libpthread.a \
  libdl.so.2 libdl.a librt.so.1 librt.a libutil.so.1 libutil.a libgcc.a libgcc_eh.a libgcc_s.so libgcc_s.so.1; do
  native="$(gcc -print-file-name="$name")"
  if [[ ! -f "$native" ]]; then
    echo "missing native linker input: $name ($native)" >&2
    exit 1
  fi
  cp -L "$native" "$STAGE/usr/lib/$name"
done

cat <<'EOF' > "$STAGE/workspace/std_app.rs"
use std::collections::HashMap;

fn main() {
    let mut map: HashMap<String, Vec<u64>> = HashMap::new();
    for i in 0..64u64 {
        map.entry(format!("tenant-{}", i % 8)).or_default().push(i * i);
    }
    let total: u64 = map.values().flat_map(|v| v.iter()).sum();
    assert_eq!(total, 85344);
    let result = format!("std_app total={total} buckets={}\n", map.len());
    std::fs::write("/workspace/std-result.txt", &result).expect("write result");
    print!("{result}");
}
EOF

# One token per line, directly reusable by a kernel exec argv builder. No cc,
# shell, GCC driver, host native search path, or Cargo acceptance is implied.
STD_ARGV=(/bin/rustc /workspace/std_app.rs --edition=2021 --sysroot=/usr
  --crate-name std_app --crate-type bin -o /workspace/std_app
  -C linker=/bin/ld.lld -C linker-flavor=ld.lld
  -C relocation-model=pic -C panic=abort -L native=/usr/lib
  -C link-arg=-pie -C link-arg=--no-mmap-output-file
  -C link-arg=--sysroot=/ -C link-arg=--dynamic-linker=/lib64/ld-linux-x86-64.so.2
  -C link-arg=/usr/lib/Scrt1.o -C link-arg=/usr/lib/crti.o
  -C link-arg=/usr/lib/crtbeginS.o -C link-arg=/usr/lib/crtendS.o
  -C link-arg=/usr/lib/crtn.o)
printf '%s\n' "${STD_ARGV[@]}" > "$STAGE/workspace/std-rustc.argv"
printf 'std_app total=85344 buckets=8\n' > "$STAGE/workspace/std-result.expected"
printf 'rustc=%s\nlinker=%s\n' "$RUSTC_BIN" "$LINKER" > "$STAGE/workspace/toolchain.txt"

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

"$ROOT/scripts/stage-cargo-fixture.sh" "$STAGE"
"$ROOT/scripts/stage-cargo-test-fixture.sh" "$STAGE"
# JCODE_PREBUILT diagnosis skips the vendor fixture (needs a seeded registry).
[[ -n "${JCODE_PREBUILT:-}" ]] || "$ROOT/scripts/stage-cargo-vendor-fixture.sh" "$STAGE"
"$ROOT/scripts/stage-cargo-proc-macro-fixture.sh" "$STAGE"
# Build script doing tempfile-crate temp/persist patterns under $TMPDIR.
"$ROOT/scripts/stage-cargo-tempfile-fixture.sh" "$STAGE"
# Agent workspace git: commit, gc (repack/prune/pack-refs), fsck, history.
"$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/git_accept.rs" \
  -C linker=/usr/bin/gcc -o "$STAGE/bin/git_accept"
copy_shared_deps "$STAGE/bin/git_accept"
cp -L "$(command -v git)" "$STAGE/bin/git"
copy_shared_deps "$STAGE/bin/git"
printf '%s\n' /workspace /bin/git_accept /bin/git /workspace/git-accept-ws \
  > "$STAGE/workspace/acceptance.d/37-git-gc.run"

# Direct rustc is intentionally used here, not a project build: this tests the
# exact staged toolchain/linker ABI in an isolated root with no host libraries.
if "$VALIDATE_HOST"; then
  command -v bwrap >/dev/null
  BWRAP=(bwrap --unshare-all --die-with-parent --bind "$STAGE" / --dev /dev
    --proc /proc --clearenv --setenv LD_LIBRARY_PATH /usr/lib
    --setenv PATH /bin --setenv HOME /workspace --chdir /workspace)
  "${BWRAP[@]}" /bin/fork_private
  "${BWRAP[@]}" /bin/vfork_accept
  "${BWRAP[@]}" /bin/xstate_accept
  "${BWRAP[@]}" /bin/exec_nopie
  "${BWRAP[@]}" /bin/syscall_accept
  "${BWRAP[@]}" /bin/memcg_accept
  # Golden: the cgroup v2 file formats/semantics on host Linux.
  "${BWRAP[@]}" --bind /sys/fs/cgroup /sys/fs/cgroup /bin/cgroup_golden
  "${BWRAP[@]}" /bin/spawn_probe
  echo "isolated subprocess capture fixture: PASS"
  "${BWRAP[@]}" "${STD_ARGV[@]}"
  "${BWRAP[@]}" /workspace/std_app
  cmp "$STAGE/workspace/std-result.expected" "$STAGE/workspace/std-result.txt"
  # Compile again inside the kernel instead of accidentally accepting host output.
  rm "$STAGE/workspace/std_app" "$STAGE/workspace/std-result.txt"
  echo "isolated direct-linker std fixture: PASS"
fi

stage_c_toolchain() {
  # Jcode's -sys crates (aws-lc, ring, zstd, sqlite, openssl) compile C in
  # build scripts, so stage a compile-only clang, llvm-ar and the headers.
  CLANG="$(readlink -f /usr/bin/clang)"
  cver="$("$CLANG" -dumpversion | cut -d. -f1)"
  mkdir -p "$STAGE/usr/bin" "$STAGE/usr/lib/clang/$cver" "$STAGE/usr/include"
  cp -L "$CLANG" "$STAGE/usr/bin/clang"
  cp -L /usr/bin/llvm-ar "$STAGE/usr/bin/llvm-ar"
  copy_shared_deps "$STAGE/usr/bin/clang"
  copy_shared_deps "$STAGE/usr/bin/llvm-ar"
  cp -rL "/usr/lib/clang/$cver/include" "$STAGE/usr/lib/clang/$cver/"
  pacman -Qlq glibc linux-api-headers openssl zlib zstd \
    | grep '^/usr/include/.*[^/]$' \
    | while IFS= read -r h; do
      mkdir -p "$STAGE$(dirname "$h")"
      cp -L "$h" "$STAGE$h"
    done
  # The link-time names plus the runtime sonames (libssl.so.4 ...) that the
  # built jcode binary loads.
  for l in /usr/lib/libssl.so /usr/lib/libssl.so.* /usr/lib/libcrypto.so /usr/lib/libcrypto.so.*; do
    if [[ -e "$l" ]]; then cp -L "$l" "$STAGE$l"; fi
  done
  # Their own runtime deps, plus the -sys libs jcode links dynamically.
  for l in /usr/lib/libssl.so.* /usr/lib/libcrypto.so.*; do
    if [[ -e "$l" ]]; then copy_shared_deps "$l"; fi
  done
  for l in /usr/lib/libbrotli{common,dec,enc}.so* /usr/lib/libz.so* /usr/lib/libzstd.so*; do
    if [[ -e "$l" ]]; then cp -L "$l" "$STAGE$l"; fi
  done
}

# Fast repro for the guest C toolchain: CLANG_PROBE=1 adds clang plus tiny
# header-search workloads to the small rustc rootfs (no Jcode inputs needed).
if [[ -n "${CLANG_PROBE:-}" ]]; then
  stage_c_toolchain
  P="$STAGE/workspace/cprobe"
  mkdir -p "$P/inc/openssl"
  echo '#define PROBE_OK 1' > "$P/inc/openssl/probe.h"
  printf '#include <stdio.h>\n#include <openssl/probe.h>\nint probe(void) { return PROBE_OK; }\n' > "$P/a.c"
  printf '%s\n' /workspace/cprobe /usr/bin/clang -v -E -I /workspace/cprobe/inc a.c \
    > "$STAGE/workspace/acceptance.d/50-clang-search.run"
  printf '%s\n' /workspace/cprobe /usr/bin/clang -O0 -fPIC -m64 --target=x86_64-unknown-linux-gnu \
    -std=c99 -I /workspace/cprobe/inc -c a.c -o /workspace/cprobe/a.o \
    > "$STAGE/workspace/acceptance.d/51-clang-compile.run"
fi

jcode_launcher=(/bin/workload-init)
if [[ ${JCODE_SMOKE_LATE_SEED:-0} == 1 ]]; then
  jcode_launcher+=(/bin/env JCODE_SMOKE_LATE_SEED=1)
fi
# Host environment does not cross the guest boot. Historical workers do not
# kill hook groups, so keep the unchanged strict fixture opt-in.
if [[ ${JCODE_SMOKE_DESCENDANTS:-0} == 1 ]]; then
  jcode_launcher+=(/bin/env JCODE_SMOKE_DESCENDANTS=1)
fi

# Give Jcode a real reaping session root. The worker and fixture retain
# their normal SIGCHLD dispositions and ownership of their direct children.
if [[ -n "${JCODE_INPUT_STAGE:-}${JCODE_PREBUILT:-}" ]]; then
  if [[ ${JCODE_SMOKE_NODE:-0} == 1 ]]; then
    cp -L "$(command -v node)" "$STAGE/bin/node"
    copy_shared_deps "$STAGE/bin/node"
    jcode_launcher+=(/bin/env JCODE_SMOKE_NODE=1)
  fi
  gcc -O2 -Wall -Wextra -Werror "$ROOT/crates/usertest/workload_init.c" -o "$STAGE/bin/workload-init"
  copy_shared_deps "$STAGE/bin/workload-init"
  gcc -O2 -Wall -Wextra -Werror "$ROOT/crates/usertest/hook_group_accept.c" -o "$STAGE/bin/hook-group-accept"
  printf '%s\n' /workspace /bin/workload-init /bin/hook-group-accept \
    > "$STAGE/workspace/acceptance.d/59-hook-group.run"
fi

if [[ -n "${JCODE_INPUT_STAGE:-}" ]]; then
  grep -Fxq 'source=a644a30ea54c4f41955623905aa0b9400eb00a81' "$JCODE_INPUT_STAGE/input-manifest"
  # Refuse stale stages with the historical kill-on-drop-only hook.
  (cd "$JCODE_INPUT_STAGE/source" && sha256sum --check --status <<'EOF'
bf2c9d2e06ad07ebff2e0136664dd10400735516e9d97f1afb2689f329134973  Cargo.lock
c8e6354ff3468989b7aefb95e9b03fd76ed287496884489b9619b79c868e95a2  crates/jcode-app-core/src/tool/remote_exec.rs
EOF
  ) || { echo 'Jcode source/lock mismatch: rerun stage-jcode-workload.sh' >&2; exit 1; }
  mkdir -p "$STAGE/workspace/j"
  cp -a --reflink=auto "$JCODE_INPUT_STAGE/source" "$JCODE_INPUT_STAGE/dependencies" "$STAGE/workspace/j/"
  cfg="$STAGE/workspace/j/source/.cargo/config.toml"
  sed -n '/^\[source.crates-io\]/,$p' "$cfg" > "$STAGE/workspace/j/sources.toml"
  # Proc-macros link with -shared, so route links through the PIE-stripping shim.
  sed -e 's@/workspace/cargo-target@/workspace/j-target@g' \
    -e 's@linker=/bin/ld.lld@linker=/bin/lld-wrap@' \
    "$STAGE/workspace/cargo-fixture/.cargo/config.toml" > "$cfg"
  cat "$STAGE/workspace/j/sources.toml" >> "$cfg"
  stage_c_toolchain
  cat >> "$cfg" <<'EOF'

[env]
CC = "/usr/bin/clang"
AR = "/usr/bin/llvm-ar"
OPENSSL_DIR = "/usr"
OPENSSL_NO_PKG_CONFIG = "1"
EOF
  # Execute half: jcode exec-worker runs bash, git, rg and coreutils.
  "$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/jcode_exec_smoke.rs" \
    -C linker=/usr/bin/gcc -o "$STAGE/bin/jcode-exec-smoke"
  copy_shared_deps "$STAGE/bin/jcode-exec-smoke"
  for t in bash sh git rg cat wc ls env mkdir rm head tail sed grep sleep; do
    p=$(command -v "$t") || { echo "diag: $t not on host, not staged" >&2; continue; }
    cp -L "$p" "$STAGE/bin/$t"
    copy_shared_deps "$STAGE/bin/$t"
  done
  printf '%s\n' /workspace/j/source "${jcode_launcher[@]}" /bin/jcode-exec-smoke /workspace/j-target/debug/jcode \
    /workspace/smoke /bin/cargo build --offline --locked --jobs 1 \
    --target-dir /workspace/j-target --package jcode --bin jcode \
    > "$STAGE/workspace/acceptance.d/61-jcode-exec.run"
  # Diagnosis only: JCODE_PREBUILT stages a ready binary so 61-jcode-exec
  # skips the guest build. Acceptance runs never set it (honest build only).
  if [[ -n "${JCODE_PREBUILT:-}" ]]; then
    mkdir -p "$STAGE/workspace/j-target/debug"
    cp "$JCODE_PREBUILT" "$STAGE/workspace/j-target/debug/jcode"
    copy_shared_deps "$STAGE/workspace/j-target/debug/jcode"
  else
  # Metal/AL2023 bench harness: one argv token per line, cwd first.
  printf '%s\n' /workspace/j/source /bin/cargo build --offline --locked --jobs 1 \
    --target-dir /workspace/j-target --package jcode --bin jcode \
    > "$STAGE/workspace/acceptance.d/60-jcode-build.run"
  fi
fi
# Diagnosis only (never acceptance): run a host-built Jcode in the guest
# without its sources, so `jcode --version` / exec-worker failures reproduce
# in minutes instead of after the hour-long guest build.
if [[ -n "${JCODE_PREBUILT:-}" && -z "${JCODE_INPUT_STAGE:-}" ]]; then
  mkdir -p "$STAGE/workspace/j/source" "$STAGE/workspace/j-target/debug"
  cp "$JCODE_PREBUILT" "$STAGE/workspace/j-target/debug/jcode"
  copy_shared_deps "$STAGE/workspace/j-target/debug/jcode"
  "$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/jcode_exec_smoke.rs" \
    -C linker=/usr/bin/gcc -o "$STAGE/bin/jcode-exec-smoke"
  copy_shared_deps "$STAGE/bin/jcode-exec-smoke"
  for t in bash sh git rg cat wc ls env mkdir rm head tail sed grep sleep; do
    p=$(command -v "$t") || { echo "diag: $t not on host, not staged" >&2; continue; }
    cp -L "$p" "$STAGE/bin/$t"
    copy_shared_deps "$STAGE/bin/$t"
  done
  printf '%s\n' /workspace/j/source "${jcode_launcher[@]}" /bin/jcode-exec-smoke /workspace/j-target/debug/jcode \
    /workspace/smoke > "$STAGE/workspace/acceptance.d/61-jexec-diag.run"
fi
if [[ ${JCODE_SMOKE_DESCENDANTS:-0} == 1 && -n ${JCODE_INPUT_STAGE:-}${JCODE_PREBUILT:-} ]]; then
  "$RUSTC_BIN" --edition=2021 -O "$ROOT/crates/usertest/jcode_hook_peer.rs" \
    -C linker=/usr/bin/gcc -o "$STAGE/bin/jcode-hook-peer"
  copy_shared_deps "$STAGE/bin/jcode-hook-peer"
  printf '%s\n' /workspace /bin/workload-init /bin/jcode-hook-peer /workspace/j-target/debug/jcode \
    > "$STAGE/workspace/acceptance.d/62-jexec-peer.run"
fi
# Optional pressure differential: use the actual toolchain bytes, not a
# synthetic kernel table limit. The guest must match the native receipt.
if [[ ${RK_SHARED_FRAME_PRESSURE:-0} == 1 ]]; then
  cc -O2 -static -Wall -Wextra -Werror "$ROOT/crates/usertest/shared_frame_pressure.c" -o "$STAGE/bin/shared-frame-pressure"
  inputs=("$STAGE"/usr/lib/libLLVM.so.* "$STAGE"/usr/lib/librustc_driver*.so "$DSTLIB/libcore.rmeta")
  "$STAGE/bin/shared-frame-pressure" "$STAGE/workspace/pressure.tmp" "$STAGE/workspace/pressure.expected" "${inputs[@]}"
  spec="$STAGE/workspace/acceptance.d/01-shared-frame-pressure"
  printf '%s\n' /workspace /bin/shared-frame-pressure /workspace/pressure.tmp /workspace/pressure.actual "${inputs[@]#"$STAGE"}" > "$spec.run"
  printf '%s\n' /workspace/pressure.actual /workspace/pressure.expected > "$spec.check"
  : > "$spec.once"
fi
# opt/ holds the baseline-side snap bench (SNAP_BENCH=1); without it every
# baseline snap column is silently empty (found by scripts/rehearse-4way.sh).
tar --format=ustar -C "$STAGE" -cf "$ARCHIVE" bin lib64 usr workspace $([[ -d "$STAGE/opt" ]] && echo opt)
# M-lazy-1: prepend the .rk-index member (boot mounts from it alone).
python3 "$ROOT/scripts/rk-tar-index.py" "$ARCHIVE"
ls -lh "$ARCHIVE"
