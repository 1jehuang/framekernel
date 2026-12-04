#!/usr/bin/env bash
# Test for scripts/stall-run.sh (no KVM, no root, ~20 s). Fake QEMUs:
#   freeze:  prints like a booting guest, then wedges silently with a child
#            that ignores SIGTERM (the KVM "entry failed" paused-VM shape)
#   slow:    prints a line every 1 s for 6 s with STALL_SECS=3: must NOT be killed
#   exits:   prints and exits 33 (isa-debug-exit pass): rc must pass through
# Each in log-file mode and in stream mode (LOG "-", for `run-qemu.sh | tee`).
# Also: killing stall-run itself takes the detached QEMU group with it, and
# every script that launches qemu-system-x86_64 goes through stall-run.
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

for mode in file stream; do
  if [[ $mode == file ]]; then L() { echo "$T/$1.log"; }; else L() { echo -; }; fi
  # 1. frozen QEMU: killed within STALL_SECS (+2 s poll slack), group included.
  rm -f "$T/child.pid"; t0=$(date +%s); set +e
  "$SR" 3 "$(L freeze)" timeout 5400 "$T/qemu-freeze" "$T/child.pid" > "$T/freeze.out" 2> "$T/freeze.err"; rc=$?; set -e
  dt=$(( $(date +%s) - t0 ))
  (( rc == 117 )) || fail "$mode freeze rc=$rc, want 117"
  (( dt <= 6 )) || fail "$mode freeze took ${dt}s, want <= 6"
  grep -q 'GATE STALL rc=117' "$T/freeze.err" || fail "$mode freeze: no GATE STALL line on stderr"
  if [[ $mode == stream ]]; then grep -q 'entry failed' "$T/freeze.out" || fail "stream freeze: output not streamed"; fi
  sleep 0.3; c=$(cat "$T/child.pid"); kill -0 "$c" 2>/dev/null && fail "$mode: grandchild $c survived"
  echo "[test-stall-run] $mode freeze: rc=117 after ${dt}s, grandchild gone"

  # 2. steady output slower than nothing but faster than the stall limit.
  set +e; "$SR" 3 "$(L slow)" "$T/qemu-slow" > "$T/slow.out" 2> "$T/slow.err"; rc=$?; set -e
  (( rc == 0 )) || fail "$mode slow rc=$rc, want 0"
  f=$T/slow.log; [[ $mode == stream ]] && f=$T/slow.out
  [[ $(grep -c tick "$f") == 6 ]] || fail "$mode slow output truncated"
  grep -q 'max quiet 1s of 3s' "$T/slow.err" || fail "$mode slow: max-quiet report missing/wrong: $(cat "$T/slow.err")"
  echo "[test-stall-run] $mode slow: rc=0, max quiet reported"

  # 3. exit status passes through.
  set +e; "$SR" 3 "$(L exits)" "$T/qemu-exits" > /dev/null 2>&1; rc=$?; set -e
  (( rc == 33 )) || fail "$mode exits rc=$rc, want 33"
  echo "[test-stall-run] $mode exits: rc=33 passed through"
done

# 4. an outer kill of stall-run (gate timeout, ^C) kills the detached QEMU too.
rm -f "$T/child.pid"
"$SR" 100 "$T/outer.log" "$T/qemu-freeze" "$T/child.pid" 2>/dev/null & W=$!
for _ in $(seq 50); do [[ -s $T/child.pid ]] && break; sleep 0.1; done
kill -TERM "$W"; wait "$W" 2>/dev/null || true; sleep 1.5
c=$(cat "$T/child.pid"); kill -0 "$c" 2>/dev/null && fail "outer kill: QEMU group survived"
echo "[test-stall-run] outer kill: QEMU group gone"

# 5. wiring: every launcher of qemu-system-x86_64 runs it under stall-run.
miss=()
for f in "$ROOT"/scripts/*.sh; do
  b=${f##*/}; [[ $b == cloud-qemu.sh || $b == test-stall-run.sh ]] && continue
  grep -vE '^\s*#' "$f" | grep -q 'qemu-system-x86_64' || continue
  grep -qE 'STALL_RUN"|stall-run.sh"' "$f" || miss+=("$b")
  bash -n "$f"
done
(( ${#miss[@]} == 0 )) || fail "QEMU launched without stall-run in: ${miss[*]}"
echo "[test-stall-run] PASS"
