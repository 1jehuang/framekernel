#!/usr/bin/env bash
# Run EVERY `#[kani::proof]` harness in crates/hal for one commit on the cloud
# runner (never the laptop). On a full pass, record a stamp keyed by the
# commit's `crates/hal` tree hash. scripts/safe-push.sh refuses a push that
# changes crates/hal unless that exact hal tree has a stamp, so a failing hal
# Kani harness blocks the push instead of rotting on main. Because the key is
# the hal subtree (hal does not depend on other crates), the stamp survives a
# rebase over commits that do not touch crates/hal.
#
# usage: scripts/gate-hal-kani.sh <rev>
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
rev=$(git rev-parse --verify "${1:?usage: $0 <rev>}^{commit}")
hal=$(git rev-parse "$rev:crates/hal")
stamps="$(git rev-parse --git-common-dir)/rk-gates/hal-kani"
mkdir -p "$stamps" target/gates
log="target/gates/hal-kani-$hal-${rev:0:12}.log"
# A stamp for this hal tree already exists: nothing to do.
if [ -f "$stamps/$hal" ]; then echo "[gate-hal-kani] already stamped: $(cat "$stamps/$hal")"; exit 0; fi
# One full-hal run at a time on the shared mem64 runner: 8 concurrent runs x
# KANI_JOBS CBMC processes exhausted its 64 GiB and killed sshd (2026-12-04).
exec 9>"$stamps/.lock"
echo "[gate-hal-kani] waiting for the hal Kani lock"
flock 9
if [ -f "$stamps/$hal" ]; then echo "[gate-hal-kani] stamped while waiting: $(cat "$stamps/$hal")"; exit 0; fi
echo "[gate-hal-kani] rev $rev crates/hal tree $hal (log $log)"
set +e
# RK_KANI_HOSTED=0: run on the 64 GiB runner itself (parallel harnesses);
# hosted verify caps a full-crate run to 1 job.
RK_KANI_HOSTED=0 KANI_JOBS="${KANI_JOBS:-4}" RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 --rev "$rev" scripts/kani-harness.sh hal >"$log" 2>&1
rc=$?
set -e
summary=$(grep -E "^Complete - " "$log" | tail -n1 || true)
echo "[gate-hal-kani] ${summary:-no Kani summary} (rc=$rc)"
grep -E "^Checking harness|^Failed Checks" "$log" | grep -B1 "^Failed Checks" || true
if [ "$rc" -ne 0 ] || [ -z "$summary" ] || ! echo "$summary" | grep -qE " 0 failures"; then
  echo "[gate-hal-kani] FAIL: hal tree $hal not stamped" >&2
  exit 1
fi
printf '%s %s %s\n' "$rev" "$(date -u +%FT%TZ)" "$summary" >"$stamps/$hal"
echo "[gate-hal-kani] PASS: stamped hal tree $hal"
