#!/usr/bin/env bash
# External networking acceptance test: boots the kernel with a QEMU e1000 NIC on
# user-mode networking and a real host HTTP server. The kernel must transmit real
# Ethernet frames, complete a TCP handshake through QEMU's NAT, and fetch a nonce
# over HTTP/1.0. Pass requires both the kernel's success exit and the nonce in serial.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=18080
# One server per host port: share net-curl/net-git's lock (cloud jobs have a
# private /tmp but the host network, so lock under the bind-mounted /srv/rk).
LOCKDIR=/tmp; [[ -d /srv/rk && -w /srv/rk ]] && LOCKDIR=/srv/rk
exec 9>"$LOCKDIR/rk-net-curl-$PORT.lock"
flock 9
WWW="$(mktemp -d)"
LOG="$ROOT/target/qemu-net-serial.log"
# Fresh checkouts (cloud jobs) have no target/ yet: tee would fail to open the
# log, keep streaming to stdout, and the nonce grep below would read nothing.
mkdir -p "$ROOT/target"
NONCE="rk-net-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
printf '%s\n' "$NONCE" > "$WWW/rust-kernel-net-probe"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WWW" >"$WWW/server.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true; rm -rf "$WWW"' EXIT
ready=0
for _ in $(seq 50); do
  if [[ $(curl --noproxy '*' -sf --max-time 1 "http://127.0.0.1:$PORT/rust-kernel-net-probe") == "$NONCE" ]]; then ready=1; break; fi
  kill -0 "$SRV" 2>/dev/null || break
  sleep 0.1
done
[[ $ready == 1 ]] || { echo 'FAIL: host server did not serve the expected nonce before boot' >&2; exit 1; }
# Do not truncate beneath the server's open descriptor: its next write would
# leave a sparse NUL prefix. Exclude the readiness GET by byte offset instead.
start=$(stat -c %s "$WWW/server.log")

set +e
QEMU_EXTRA_ARGS="-netdev user,id=n0 -device e1000,netdev=n0" "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
status=("${PIPESTATUS[@]}")
set -e
[[ ${status[1]} == 0 ]] || { echo 'FAIL: guest serial log not retained' >&2; exit 1; }
rc=${status[0]}
tail -c "+$((start + 1))" "$WWW/server.log" > "$WWW/guest-server.log"
echo "--- host server log (after readiness) ---"; cat "$WWW/guest-server.log"
if [[ $rc -ne 0 ]]; then echo "FAIL: kernel boot rc=$rc" >&2; exit 1; fi
grep -q "NET ok: external HTTP GET status=\"HTTP/1.0 200 OK\".*body=\"$NONCE\"" "$LOG" || { echo "FAIL: nonce $NONCE not fetched" >&2; exit 1; }
grep -Fq '"GET /rust-kernel-net-probe HTTP/1.0" 200 ' "$WWW/guest-server.log" || { echo "FAIL: host server saw no successful guest request" >&2; exit 1; }
echo "PASS: external e1000 TX/RX + TCP + HTTP exchange verified (nonce $NONCE)"
