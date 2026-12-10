#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
receipt=docs/evidence/retained-handles-replay.txt
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
python3 scripts/check-retained-handles.py "$receipt" >"$tmp/report"
grep -Fx '16,144,16,91,0,37,158896' "$tmp/report"
{ cat "$receipt"; echo 'RETAIN-FAIL line=40 fixture'; } >"$tmp/bad"
if python3 scripts/check-retained-handles.py "$tmp/bad" >"$tmp/out" 2>"$tmp/err"; then exit 1; fi
test ! -s "$tmp/out"
grep -Fx 'retained handle fixture reported failure' "$tmp/err"
# Fullwidth digits are not emitted by the guest's numeric formatter.
sed 's/live=16/live=1６/' "$receipt" >"$tmp/bad"
if python3 scripts/check-retained-handles.py "$tmp/bad" >"$tmp/out" 2>"$tmp/err"; then exit 1; fi
test ! -s "$tmp/out"
grep -q '^malformed sample:' "$tmp/err"
