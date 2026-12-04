#!/usr/bin/env bash
# Build syzkaller's program generator + C converter (pinned rev, cached under
# /srv/rk/cache on the cloud runner) and generate N random syzkaller programs
# restricted to the syscalls rust-kernel implements (fuzz/syzkaller/enabled.txt,
# derived from crates/kernel/src/syscall_policy.rs SUPPORTED). Each program is
# converted with `syz-prog2c -trace` (prints `### call=N errno=E` per call) and
# compiled as a static binary, ready for syz_driver on either kernel.
#
# usage: scripts/syz-gen.sh <outdir> [count] [first-seed] [calls-per-prog]
#   outdir/progs/NNNN.syz  outdir/c/NNNN.c  outdir/bin/syzNNNNNN
# Runner only (needs network for the first Go/syzkaller fetch).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$1"; COUNT="${2:-200}"; SEED0="${3:-1}"; LEN="${4:-12}"
SYZ_REV=e68b3235193e483e18c4e9116926a8f146e3d574
GO_VER=1.26.11
CACHE="${SYZ_CACHE:-/srv/rk/cache/syz}"
mkdir -p "$CACHE" "$OUT"/{progs,c,bin}
export GOPATH="$CACHE/gopath" GOCACHE="$CACHE/gocache" GOTOOLCHAIN=local
if [[ "$("$CACHE/go/bin/go" version 2>/dev/null)" != *"go$GO_VER "* ]]; then
  rm -rf "$CACHE/go"
  curl -fsSL "https://go.dev/dl/go$GO_VER.linux-amd64.tar.gz" | tar -C "$CACHE" -xz
fi
export PATH="$CACHE/go/bin:$PATH"
# rk patch 2: syz-mutate -disable-file (exact call names to drop, one per line).
S="$CACHE/syzkaller-$SYZ_REV-rk2"
if [[ ! -x "$S/bin/syz-mutate" || ! -x "$S/bin/syz-prog2c" ]]; then
  rm -rf "$S"; git clone -q https://github.com/google/syzkaller "$S"
  git -C "$S" checkout -q "$SYZ_REV"
  git -C "$S" apply "$ROOT/fuzz/syzkaller/syz-mutate-disable.patch"
  env -u GOFLAGS TERM=dumb make -C "$S" mutate prog2c >"$CACHE/build.log" 2>&1 || { tail -40 "$CACHE/build.log"; exit 1; }
fi
MUT="$S/bin/syz-mutate"; P2C="$S/bin/syz-prog2c"

# Resolve the enable list: each implemented syscall plus its `$variant`
# descriptions; names syzkaller lacks are dropped (logged).
NOVARIANT=" open openat openat2 ioctl read write readv writev pread64 pwrite64 mount umount2 "
ENABLED=()
while read -r n _; do
  [[ -z "$n" || "$n" == \#* ]] && continue
  k=0
  grep -qE "^$n\(" "$S"/sys/linux/*.txt && { ENABLED+=("$n"); k=1; }
  if [[ "$NOVARIANT" != *" $n "* ]]; then
    grep -qE "^$n\\$" "$S"/sys/linux/*.txt && { ENABLED+=("$n\$*"); k=1; }
  fi
  (( k )) || echo "syz-gen: no syzkaller description for $n" >&2
done < "$ROOT/fuzz/syzkaller/enabled.txt"
while read -r v _; do [[ -z "$v" || "$v" == \#* ]] || ENABLED+=("$v"); done < "$ROOT/fuzz/syzkaller/variants.txt"
# Drop the device-driver `$` variants of NOVARIANT calls (a base-name enable
# matches all of them), keeping the generic ones listed in variants.txt.
for n in $NOVARIANT; do grep -ohE "^$n[\$][A-Za-z0-9_]+" "$S"/sys/linux/*.txt || true; done | sort -u \
  | grep -vxF -f <(grep -v '^#' "$ROOT/fuzz/syzkaller/variants.txt") > "$OUT/disable.txt" || true
# Socket calls: keep only `$` variants for the families rust-kernel implements
# (AF_UNIX, AF_INET TCP/UDP, generic SOL_SOCKET). syzkaller's ~1000 netlink,
# inet6, sctp, bt, can... variants otherwise make setsockopt/getsockopt/
# sendmsg ~0% successful on rk *and* Linux (diff-linux.sh coverage table),
# because the fds they need come from sockets neither kernel creates here.
SOCKCALLS="socket socketpair setsockopt getsockopt bind connect listen accept accept4 sendto sendmsg sendmmsg recvfrom recvmsg recvmmsg getsockname getpeername shutdown"
KEEP='^[a-z0-9_]+[$]((unix|tcp|udp|sock|inet_tcp|inet_udp|inet_int|inet_buf|inet_opts|inet_mreq|inet_group|inet_msfilter|inet_IP|auto_SO|auto_IP|auto_TCP|auto_UDP)([_A-Z]|$)|inet$|auto$)'
for n in $SOCKCALLS; do grep -ohE "^$n[\$][A-Za-z0-9_]+" "$S"/sys/linux/*.txt || true; done | sort -u \
  | grep -vE "$KEEP" >> "$OUT/disable.txt" || true
EN=$(IFS=,; echo "${ENABLED[*]}")
echo "$EN" | tr , '\n' > "$OUT/enable-resolved.txt"
echo "syz-gen: ${#ENABLED[@]} enable patterns, $COUNT programs from seed $SEED0, len $LEN"

gen() {
  local s=$1 id; id=$(printf '%06d' "$s")
  "$MUT" -os linux -arch amd64 -seed "$s" -len "$LEN" -enable "$EN" -disable-file "$OUT/disable.txt" > "$OUT/progs/$id.syz" 2>/dev/null || return 0
  "$P2C" -os linux -arch amd64 -prog "$OUT/progs/$id.syz" -trace -sandbox "" -repeat 1 -procs 1 \
    > "$OUT/c/$id.c" 2>/dev/null || { rm -f "$OUT/c/$id.c"; return 0; }
  # rust-kernel enforces W^X (mmap PROT_WRITE|PROT_EXEC -> EACCES, a scoped
  # policy divergence), so map syzkaller's data area RW instead of RWX.
  sed -i 's#/\*prot=PROT_WRITE|PROT_READ|PROT_EXEC\*/ 7ul#/*prot=PROT_WRITE|PROT_READ*/ 3ul#' "$OUT/c/$id.c"
  gcc -O1 -static -w -o "$OUT/bin/syz$id" "$OUT/c/$id.c" -lpthread 2>/dev/null || rm -f "$OUT/bin/syz$id"
}
export -f gen; export OUT MUT P2C EN LEN
"$MUT" -os linux -arch amd64 -seed 1 -len 2 -enable "$EN" -disable-file "$OUT/disable.txt" >/dev/null 2>"$OUT/mutate-check.err" \
  || { echo "syz-gen: syz-mutate failed:"; grep -v '^disabling' "$OUT/mutate-check.err" | head -5; exit 1; }
seq "$SEED0" $((SEED0 + COUNT - 1)) | xargs -P "$(nproc)" -I{} bash -c 'gen {}'
echo "syz-gen: built $(ls "$OUT/bin" | wc -l)/$COUNT binaries"
