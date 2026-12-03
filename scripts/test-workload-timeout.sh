#!/usr/bin/env bash
# DRY_RUN test of the 4-way per-workload hard timeout (no AWS, no root).
# Builds scripts/baseline-runner (the gVisor/FC in-guest runner) and runs it in
# a bwrap pid namespace over a fake /workspace.pristine with three specs:
#   10-hang:   a workload that never exits
#   20-orphan: exits at once but leaves a survivor holding stderr (the
#              46-orphan-teardown shape that hung gVisor/FC until TTL)
#   30-ok:     a normal workload that must still be measured afterwards
# Pass iff both hangs are logged TIMEOUT within the limit and 30-ok has n=2.
# Also checks the AL2023 user-data loop's watchdog the same way (bash only).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/target"; T=$(mktemp -d -p "$ROOT/target" timeout-test.XXXX); trap 'rm -rf "$T"' EXIT
rustup run stable rustc --edition 2021 -O --target x86_64-unknown-linux-musl \
  -C target-feature=+crt-static -o "$T/rk-bench-runner" "$ROOT/scripts/baseline-runner/main.rs"
A="$T/pristine/acceptance.d"; mkdir -p "$A"
printf '%s\n' / /bin/sleep 1000 > "$A/10-hang.run"
printf '%s\n' / /bin/sh -c 'sleep 1000 & exit 0' > "$A/20-orphan.run"
printf '%s\n' / /bin/true > "$A/30-ok.run"
fail=0
start=$(date +%s)
timeout 120 bwrap --unshare-pid --die-with-parent --ro-bind /usr /usr --symlink usr/bin /bin \
  --symlink usr/lib /lib --symlink usr/lib /lib64 --proc /proc --dev /dev --tmpfs /tmp \
  --bind "$T/pristine" /workspace.pristine --dir /workspace --ro-bind "$T/rk-bench-runner" /rk-bench-runner \
  /rk-bench-runner t-bench 2 --timeout=3 > "$T/out.log" 2>&1 || true
el=$(( $(date +%s) - start ))
cat "$T/out.log"
grep -q '\[bench-summary\] scripted_10-hang n=0 TIMEOUT' "$T/out.log" || { echo "[timeout-test] FAIL runner: 10-hang not TIMEOUT"; fail=1; }
grep -q '\[bench-summary\] scripted_20-orphan n=0 TIMEOUT' "$T/out.log" || { echo "[timeout-test] FAIL runner: 20-orphan not TIMEOUT"; fail=1; }
grep -q '\[bench-summary\] scripted_30-ok n=2 ' "$T/out.log" || { echo "[timeout-test] FAIL runner: 30-ok not measured n=2"; fail=1; }
(( el < 60 )) || { echo "[timeout-test] FAIL runner: took ${el}s"; fail=1; }

# AL2023 loop: extract the run() helper from the user-data and drive it.
S="$T/al"; mkdir -p "$S"
python3 - "$ROOT/scripts/aws-linux-baseline.sh" > "$S/fn.sh" <<'PY'
import re, sys
src = open(sys.argv[1]).read()
body = src[src.index("<<EOF") + 6 : src.rindex("\nEOF")]
# Unescape the unquoted heredoc and keep only the watchdog + run() helpers.
body = body.replace("\\$", "$").replace("\\`", "`")
start = body.index("# WATCHDOG-BEGIN"); end = body.index("# WATCHDOG-END")
print(body[start:end])
PY
cat > "$S/drive.sh" <<EOS
set -u
log() { echo "[t-linux] \$*"; }
WORKLOAD_TIMEOUT=3 WD_ROOT=/
cd /tmp
source "$S/fn.sh"
for c in "/bin/sleep 1000" "/bin/sh -c 'sleep 1000 & exit 0'" /bin/true; do
  wd_start
  eval "\$c" >/dev/null 2>/tmp/rk-t-err; rc=\$?
  wd_stop
  [ -e /tmp/wd.fired ] && rc=124
  echo "[\$c] rc=\$rc"
done
n=\$(pgrep -c -x sleep || true); echo "survivors=\$n"
EOS
start=$(date +%s)
timeout 60 bwrap --unshare-pid --die-with-parent --dev-bind / / --proc /proc --tmpfs /tmp bash "$S/drive.sh" > "$S/out" 2>&1 || true
el=$(( $(date +%s) - start ))
cat "$S/out"
grep -q '^\[/bin/sleep 1000\] rc=124$' "$S/out" || { echo "[timeout-test] FAIL linux: hang not rc=124"; fail=1; }
grep -q '^\[/bin/true\] rc=0$' "$S/out" || { echo "[timeout-test] FAIL linux: ok not rc=0"; fail=1; }
grep -q '^survivors=0$' "$S/out" || { echo "[timeout-test] FAIL linux: orphan survivors not reaped"; fail=1; }
(( el < 30 )) || { echo "[timeout-test] FAIL linux: took ${el}s"; fail=1; }
(( fail == 0 )) && echo "[timeout-test] PASS (runner + linux loop)"
exit $fail
