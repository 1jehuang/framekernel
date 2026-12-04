#!/usr/bin/env bash
# Test for scripts/stall-run.sh (no KVM, no root, ~10 s). Fake QEMUs:
#   freeze:  prints like a booting guest, then wedges silently with a child
#            that ignores SIGTERM (the KVM "entry failed" paused-VM shape)
#   slow:    prints a line every 1 s for 6 s with STALL_SECS=3: must NOT be killed
#   exits:   prints and exits 33 (isa-debug-exit pass): rc must pass through
# Also checks rehearse-4way-job.sh routes rk QEMU through stall-run.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SR="$ROOT/scripts/stall-run.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail() { echo "[test-stall-run] FAIL: $*"; exit 1; }

cat > "$T/qemu-freeze" <<'EOF'
#!/usr/bin/env bash
trap '' TERM
echo "[rust-kernel] booting"; echo "KVM: entry failed, hardware error 0x7"
bash -c "trap '' TERM; echo \$\$ > $1; exec sleep 1000" &
sleep 1000
EOF
cat > "$T/qemu-slow" <<'EOF'
#!/usr/bin/env bash
for i in 1 2 3 4 5 6; do echo "tick $i"; sleep 1; done
EOF
cat > "$T/qemu-exits" <<'EOF'
#!/usr/bin/env bash
echo "[verdict] pass"; exit 33
EOF
chmod +x "$T"/qemu-*

# 1. frozen QEMU: killed within STALL_SECS (+2 s poll slack), group included.
t0=$(date +%s); set +e
"$SR" 3 "$T/freeze.log" timeout 5400 "$T/qemu-freeze" "$T/child.pid" 2>/dev/null; rc=$?; set -e
dt=$(( $(date +%s) - t0 ))
(( rc == 125 )) || fail "freeze rc=$rc, want 125"
(( dt <= 5 )) || fail "freeze took ${dt}s, want <= 5"
grep -q 'no output for 3s' "$T/freeze.log" || fail "freeze log lacks stall line"
sleep 0.2; c=$(cat "$T/child.pid"); kill -0 "$c" 2>/dev/null && fail "grandchild $c survived"
echo "[test-stall-run] freeze: killed rc=125 after ${dt}s, grandchild gone"

# 2. steady output slower than nothing but faster than the stall limit.
set +e; "$SR" 3 "$T/slow.log" "$T/qemu-slow"; rc=$?; set -e
(( rc == 0 )) || fail "slow rc=$rc, want 0"
[[ $(grep -c tick "$T/slow.log") == 6 ]] || fail "slow log truncated"
echo "[test-stall-run] slow: completed rc=0"

# 3. exit status passes through.
set +e; "$SR" 3 "$T/exits.log" "$T/qemu-exits"; rc=$?; set -e
(( rc == 33 )) || fail "exits rc=$rc, want 33"
echo "[test-stall-run] exits: rc=33 passed through"

# 4. wiring.
grep -q 'stall-run.sh" "${RK_STALL_SECS:-1800}" "$O/rk-console.log"' "$ROOT/scripts/rehearse-4way-job.sh" \
  || fail "rehearse-4way-job.sh does not run rk QEMU under stall-run"
bash -n "$ROOT/scripts/rehearse-4way-job.sh"
echo "[test-stall-run] PASS"
