#!/usr/bin/env bash
# Replays known stale-tree commits (must be refused) and clean ones (must pass).
# usage: scripts/test-stale-guard.sh   (needs full history)
set -u
cd "$(git rev-parse --show-toplevel)"
fail=0
for c in 72ca6bd 9517e9e 2c31e99 b66c11e 08b04ba e7e067d; do
  python3 scripts/stale-guard.py "$c^" "$c" >/dev/null && { echo "MISSED stale $c"; fail=1; }
done
for c in e25ab37 7b14000 f6438cb 5bd5814 c8c4543 d93602b 25d0638 a0a9f4d; do
  python3 scripts/stale-guard.py "$c^" "$c" >/dev/null || { echo "FALSE POSITIVE $c"; fail=1; }
done
[ $fail = 0 ] && echo "stale-guard: ok (6 stale refused, 8 clean passed)"
exit $fail
