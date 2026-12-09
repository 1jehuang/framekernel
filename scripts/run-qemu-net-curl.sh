#!/usr/bin/env bash
# Userspace networking acceptance: the host's real `curl` runs inside the guest
# (compiler rootfs) and fetches a nonce from a host HTTP server through the
# kernel's AF_INET sockets -> smoltcp -> e1000 -> QEMU user networking
# (10.0.2.2 is the host loopback). Pass needs the nonce in the guest serial
# output and the request in the host server log.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT=18080
# The guest's URLs hard-code the port, so concurrent jobs on one host must
# take turns (a second server would die with EADDRINUSE and the guest's
# connect would be refused). Cloud jobs each run in their own container (private
# /tmp) but share the host network, so lock under the bind-mounted /srv/rk when
# writable; run-qemu-net-git.sh takes the same lock file.
LOCKDIR=/tmp; [[ -d /srv/rk && -w /srv/rk ]] && LOCKDIR=/srv/rk
exec 9>"$LOCKDIR/rk-net-curl-$PORT.lock"
flock 9
WWW="$(mktemp -d)"
NONCE="rk-curl-$(od -An -N8 -tx8 /dev/urandom | tr -d ' ')"
# The kernel's own boot-time e1000 probe fetches the same path first.
printf '%s\n' "$NONCE" > "$WWW/rust-kernel-net-probe"
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$WWW" >"$WWW/server.log" 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null || true; rm -rf "$WWW"' EXIT
# Readiness must come from *this* server (the nonce matches and it is still
# alive): a leftover server from another job would otherwise answer here
# while ours died with EADDRINUSE.
for _ in $(seq 50); do [[ "$(curl -sf "http://127.0.0.1:$PORT/rust-kernel-net-probe")" == "$NONCE" ]] && break; sleep 0.1; done
kill -0 $SRV 2>/dev/null || { echo "FAIL: host server on :$PORT did not start" >&2; cat "$WWW/server.log" >&2; exit 1; }
: > "$WWW/server.log"

export NET_CURL=1
# e1000e (82574L): legacy rings like e1000 plus MSI, so RX/TX completions are
# interrupt-driven (QEMU's 82540EM e1000 has no MSI and falls back to polling).
NIC_MODEL="${NIC_MODEL:-e1000e}"
export RUSTC_QEMU_EXTRA="-netdev user,id=n0 -device $NIC_MODEL,netdev=n0"
RUN_DIR="${RUSTC_QEMU_RUN_DIR:-$ROOT/target}"
set +e
"$ROOT/scripts/run-qemu-rustc.sh"
rc=$?
set -e
LOG="$RUN_DIR/qemu-rustc.serial.log"
echo "--- host server log ---"; cat "$WWW/server.log"
[[ $rc -eq 0 ]] || { echo "FAIL: guest run rc=$rc" >&2; exit 1; }
grep -Fq 'THAW authority: restored no_new_privs remained set after prctl clear returned EINVAL' "$LOG" || { echo 'FAIL: missing restored no_new_privs receipt' >&2; exit 1; }
grep -Fq 'NET grant: fork inherited endpoint, thaw denied it, source retained it' "$LOG" || { echo 'FAIL: no fork/thaw authority proof in guest' >&2; exit 1; }
grep -Fq 'NET egress: default tenant connect denied' "$LOG" || { echo 'FAIL: default-deny tenant was not exercised' >&2; exit 1; }
if grep -aFq 'GET /egress-must-not-arrive' "$WWW/server.log"; then echo 'FAIL: ungranted request reached host' >&2; exit 1; fi
grep -q 'NET: e1000 attached to the AF_INET socket stack' "$LOG" || { echo "FAIL: e1000 not attached" >&2; exit 1; }
grep -q 'NET curl http://10.0.2.2:18080/[^ ]* exit status=0' "$LOG" || { echo "FAIL: guest curl by address did not exit 0" >&2; exit 1; }
grep -q 'NET curl http://10.0.2.2.sslip.io:18080/[^ ]* exit status=0' "$LOG" || { echo "FAIL: guest curl by hostname (DNS) did not exit 0" >&2; exit 1; }
# The kernel probe prints body="NONCE"; curl's own stdout is the bare line.
grep -q "^$NONCE" "$LOG" || { echo "FAIL: curl output lacks nonce $NONCE" >&2; exit 1; }
n=$(grep -c 'GET /rust-kernel-net-probe' "$WWW/server.log" || true)
[[ $n -ge 3 ]] || { echo "FAIL: host server saw $n request(s), want kernel probe + 2 curls" >&2; exit 1; }
idle=$(grep -o 'NET idle: .*' "$LOG" | head -1 || true)
[[ -n "$idle" ]] || { echo "FAIL: no idle-socket measurement" >&2; exit 1; }
echo "$idle"
if [[ "$NIC_MODEL" == e1000e ]]; then
  # Kernel-side interrupt-driven GET (CPU halted between polls; the same
  # marker shape the metal launcher checks for ENA).
  grep -aq 'e1000 irq_live=true nic_1ms_polls=0 device_irqs=[1-9]' "$LOG" || { echo "FAIL: no interrupt-driven e1000 GET marker" >&2; grep -a 'irq_live' "$LOG" >&2; exit 1; }
  # Polling disabled: the NIC is interrupt-driven, waiters got no 1 ms poll
  # deadline, and CPU 0 halted (wakeups bounded by the 4 ms tick, not 1 ms).
  [[ "$idle" == *"irq_live=true"* ]] || { echo "FAIL: NIC MSI not live" >&2; exit 1; }
  [[ "$idle" =~ device_irqs=([0-9]+) ]] && (( BASH_REMATCH[1] > 0 )) || { echo "FAIL: no device interrupts" >&2; exit 1; }
  [[ "$idle" == *"nic_1ms_polls=0 "* ]] || { echo "FAIL: 1 ms NIC polling still armed" >&2; exit 1; }
  [[ "$idle" =~ over\ ([0-9]+)\ ms.*hlt_wakes=([0-9]+) ]] || { echo "FAIL: unparsable idle line" >&2; exit 1; }
  ms=${BASH_REMATCH[1]}; wakes=${BASH_REMATCH[2]}
  (( ms >= 1500 && wakes * 2 < ms )) || { echo "FAIL: $wakes idle wakeups in $ms ms (>= one per 2 ms)" >&2; exit 1; }
fi
echo "PASS: guest curl fetched $NONCE from the host over AF_INET + $NIC_MODEL, by address and via DNS ($n requests)"
