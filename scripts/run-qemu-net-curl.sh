#!/usr/bin/env bash
# Userspace networking acceptance: the host's real `curl` runs inside the guest
# (compiler rootfs) and fetches a nonce from a host HTTP server through the
# kernel's AF_INET sockets -> smoltcp -> e1000 -> QEMU user networking
# (10.0.2.2 is the host loopback). Pass needs the nonce in the guest serial
# output and the request in the host server log.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=18080
WWW="$(mktemp -d)"
NONCE="rk-curl-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
# The kernel's own boot-time e1000 probe fetches the same path first.
printf '%s\n' "$NONCE" > "$WWW/rust-kernel-net-probe"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WWW" >"$WWW/server.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true; rm -rf "$WWW"' EXIT
for _ in $(seq 50); do curl -sf "http://127.0.0.1:$PORT/rust-kernel-net-probe" >/dev/null && break; sleep 0.1; done
: > "$WWW/server.log"

export NET_CURL=1
export RUSTC_QEMU_EXTRA="-netdev user,id=n0 -device e1000,netdev=n0"
RUN_DIR="${RUSTC_QEMU_RUN_DIR:-$ROOT/target}"
set +e
"$ROOT/scripts/run-qemu-rustc.sh"
rc=$?
set -e
LOG="$RUN_DIR/qemu-rustc.serial.log"
echo "--- host server log ---"; cat "$WWW/server.log"
[[ $rc -eq 0 ]] || { echo "FAIL: guest run rc=$rc" >&2; exit 1; }
grep -q 'NET: e1000 attached to the AF_INET socket stack' "$LOG" || { echo "FAIL: e1000 not attached" >&2; exit 1; }
grep -q 'NET curl http://10.0.2.2:18080/[^ ]* exit status=0' "$LOG" || { echo "FAIL: guest curl by address did not exit 0" >&2; exit 1; }
grep -q 'NET curl http://10.0.2.2.sslip.io:18080/[^ ]* exit status=0' "$LOG" || { echo "FAIL: guest curl by hostname (DNS) did not exit 0" >&2; exit 1; }
# The kernel probe prints body="NONCE"; curl's own stdout is the bare line.
grep -q "^$NONCE" "$LOG" || { echo "FAIL: curl output lacks nonce $NONCE" >&2; exit 1; }
n=$(grep -c 'GET /rust-kernel-net-probe' "$WWW/server.log" || true)
[[ $n -ge 3 ]] || { echo "FAIL: host server saw $n request(s), want kernel probe + 2 curls" >&2; exit 1; }
echo "PASS: guest curl fetched $NONCE from the host over AF_INET + e1000, by address and via DNS ($n requests)"
