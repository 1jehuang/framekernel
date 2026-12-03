#!/usr/bin/env bash
# Inside a cloud-qemu job container: make rustc VER the "stable" toolchain for
# this job only, then exec the job. Toolchains are cached on the runner under
# /srv/rk/toolchains so only the first job per version downloads.
# Usage (via cloud-qemu.sh --rust VER): cloud-rust-wrap.sh VER SCRIPT [ARGS...]
set -euo pipefail
V=$1; shift
T=$V-x86_64-unknown-linux-gnu
C=/srv/rk/toolchains/$T
TC="$HOME/.rustup/toolchains"
if [[ ! -x $C/bin/rustc ]]; then
  echo "[rust-wrap] installing $V (cached at $C)"
  rustup toolchain install "$V" --profile minimal -c rust-src,rustfmt,clippy \
    -t x86_64-unknown-linux-musl,x86_64-unknown-none,x86_64-unknown-uefi >/dev/null
  mkdir -p /srv/rk/toolchains; rm -rf "$C.tmp"; cp -a "$TC/$T" "$C.tmp"; mv -T "$C.tmp" "$C" 2>/dev/null || rm -rf "$C.tmp"
fi
[[ -e $TC/$T && ! -L $TC/$T ]] || ln -sfn "$C" "$TC/$T"
rm -rf "$TC/stable-x86_64-unknown-linux-gnu"; ln -s "$T" "$TC/stable-x86_64-unknown-linux-gnu"
export RUSTUP_TOOLCHAIN=$V
echo "[rust-wrap] $(rustc -V) / $(cargo -V)"
exec "$@"
