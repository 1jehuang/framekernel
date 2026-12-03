#!/usr/bin/env bash
# `git clone https://` acceptance: the host's real git (+ git-remote-https,
# libcurl, OpenSSL) runs inside the guest and clones a host repository over
# TLS through the kernel's AF_INET sockets -> smoltcp -> NIC -> QEMU user
# networking. The URL uses a wildcard-DNS name (10.0.2.2.sslip.io), so the
# guest resolver (resolv.conf from the DHCP lease) is on the path too. The
# server cert is a fresh self-signed one for that name, handed to git via
# http.sslCAInfo, so certificate verification stays on.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=18080   # the kernel's boot-time NIC probe fetches from here
TLS_PORT=18443
# Fixed ports: concurrent jobs on one host take turns (same lock as
# run-qemu-net-curl.sh, which also serves 18080). Cloud jobs run in separate
# containers sharing the host network, so the lock must live on the shared
# /srv/rk mount, not the container-private /tmp.
LOCK_DIR=/tmp
[[ -d /srv/rk && -w /srv/rk ]] && LOCK_DIR=/srv/rk
exec 9>"$LOCK_DIR/rk-net-curl-$PORT.lock"
flock 9
WORK="$(mktemp -d)"
NONCE="rk-git-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
HOST=10.0.2.2.sslip.io
# Wait for the servers to die so the next job holding the lock can bind.
trap 'kill ${SRV:-} ${TLS:-} 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$WORK"' EXIT

mkdir -p "$WORK/www" "$WORK/src" "$WORK/net-git"
printf '%s\n' "$NONCE" > "$WORK/www/rust-kernel-net-probe"
# The repository: two commits, served with git's "dumb" HTTP protocol
# (static files + info/refs), so any HTTPS file server works.
git -C "$WORK/src" init -q -b main
printf '%s\n' "$NONCE" > "$WORK/src/nonce.txt"
seq 1 20000 > "$WORK/src/numbers.txt"
git -C "$WORK/src" add -A
git -C "$WORK/src" -c user.name=rk -c user.email=rk@localhost commit -qm one
echo two >> "$WORK/src/nonce.txt.extra"
git -C "$WORK/src" add -A
git -C "$WORK/src" -c user.name=rk -c user.email=rk@localhost commit -qm two
git clone -q --bare "$WORK/src" "$WORK/www/repo.git"
git -C "$WORK/www/repo.git" repack -adq
git -C "$WORK/www/repo.git" update-server-info

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$HOST" \
  -addext "subjectAltName=DNS:$HOST" \
  -keyout "$WORK/key.pem" -out "$WORK/net-git/ca.pem" 2>/dev/null
printf 'https://%s:%s/repo.git\n' "$HOST" "$TLS_PORT" > "$WORK/net-git/url"

python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WORK/www" >"$WORK/http.log" 2>&1 &
SRV=$!
cat > "$WORK/tls.py" <<'EOF'
import http.server, ssl, sys, functools
port, root, cert, key = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory=root)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), h)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
EOF
python3 "$WORK/tls.py" "$TLS_PORT" "$WORK/www" "$WORK/net-git/ca.pem" "$WORK/key.pem" >"$WORK/tls.log" 2>&1 &
TLS=$!
ready=0
for _ in $(seq 100); do
  curl -sf "http://127.0.0.1:$PORT/rust-kernel-net-probe" | grep -qx "$NONCE" &&
    curl -sf --cacert "$WORK/net-git/ca.pem" --resolve "$HOST:$TLS_PORT:127.0.0.1" \
      "https://$HOST:$TLS_PORT/repo.git/info/refs" >/dev/null && { ready=1; break; }
  sleep 0.1
done
# A stale server from an earlier job would hand the guest the wrong nonce
# or certificate; refuse to run against it.
[[ $ready -eq 1 ]] || { echo "FAIL: host servers not ready (port in use?)" >&2; cat "$WORK/http.log" "$WORK/tls.log" >&2; exit 1; }
: > "$WORK/tls.log"

export NET_GIT="$WORK/net-git"
NIC_MODEL="${NIC_MODEL:-e1000}"
export RUSTC_QEMU_EXTRA="-netdev user,id=n0 -device $NIC_MODEL,netdev=n0"
RUN_DIR="${RUSTC_QEMU_RUN_DIR:-$ROOT/target}"
set +e
"$ROOT/scripts/run-qemu-rustc.sh"
rc=$?
set -e
LOG="$RUN_DIR/qemu-rustc.serial.log"
echo "--- host TLS server log ---"; cat "$WORK/tls.log"
[[ $rc -eq 0 ]] || { echo "FAIL: guest run rc=$rc" >&2; exit 1; }
grep -q "NET git clone https://$HOST:$TLS_PORT/repo.git exit status=0 nonce=$NONCE" "$LOG" ||
  { echo "FAIL: guest git clone did not check out nonce $NONCE" >&2; exit 1; }
grep -q 'GET /repo.git/objects/pack/' "$WORK/tls.log" ||
  { echo "FAIL: host TLS server never served the pack" >&2; exit 1; }
echo "PASS: guest git cloned $NONCE over https://$HOST (DNS + TLS + AF_INET + $NIC_MODEL)"
