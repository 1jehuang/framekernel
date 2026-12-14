#!/usr/bin/env bash
# Release gate: a candidate revision is releasable only if every proof and
# boot gate is green on a CLEAN tree of exactly that revision (no working-tree
# overlay, no local edits, no cached evidence from another revision).
#
#   scripts/release-gate.sh [REV]          default REV=HEAD
#   scripts/release-gate.sh --selftest     verdict logic rejects any red/missing gate
#
# Gates (all required, all run, verdict printed per gate):
#   light-gates        scripts/light-gates.sh               local, git archive of REV
#   syscall-panics     scripts/lint-syscall-panics.py       strict, no path filtering
#   check-proof-wiring scripts/check-proof-wiring.py        local, git archive of REV
#   run-qemu           scripts/run-qemu.sh                  local QEMU, git archive of REV
#   verify-verus       cloud-qemu.sh --mem64 --rev REV scripts/verify-verus.sh
#   kani-safety        RK_IMAGE=rk-kani cloud-qemu.sh --mem64 --rev REV scripts/kani-safety-harnesses.sh
# Cloud gates always run with RK_NO_LAUNCH=1: if no runner exists they are
# RED (rc 3), never silently skipped and never a reason to launch one. No
# AWS bare-metal acceptance is run or implied: that remains a separate row in
# docs/SERVERLESS-RELEASE-CONTRACT.md.
# A receipt (rev, tree, per-gate rc) is written to target/release-gate/<rev>.txt.
# RELEASE_GATE_SKIP_CLOUD=1 is for dry runs only: skipped gates count as RED.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
ROOT=$PWD
GATES=(light-gates syscall-panics check-proof-wiring run-qemu verify-verus kani-safety)

# verdict <receipt>: 0 iff every gate in GATES has exactly one "gate rc=0" line.
verdict() {
  local f=$1 g bad=0 n
  for g in "${GATES[@]}"; do
    n=$(grep -c "^$g rc=" "$f")
    if [[ $n != 1 ]] || ! grep -qx "$g rc=0" "$f"; then
      echo "release-gate: RED $g ($(grep "^$g rc=" "$f" | tr '\n' ' ' || true)${n/#0/missing})"
      bad=1
    fi
  done
  return $bad
}

if [[ ${1:-} == --selftest ]]; then
  t=$(mktemp); good=$(printf '%s rc=0\n' "${GATES[@]}")
  echo "$good" >"$t"; verdict "$t" >/dev/null || { echo "selftest: green receipt rejected"; exit 1; }
  for g in "${GATES[@]}"; do
    for m in "s/^$g rc=0\$/$g rc=1/" "/^$g rc=/d" "s/^$g rc=0\$/$g rc=0\n$g rc=1/" "s/^$g rc=0\$/$g rc=skipped/"; do
      echo "$good" | sed "$m" >"$t"
      if verdict "$t" >/dev/null; then echo "selftest: mutant survived: $g $m"; exit 1; fi
    done
    echo "release-gate: mutants KILLED for $g (red, missing, duplicate, skipped)"
  done
  rm -f "$t"; echo "release-gate: selftest PASS"; exit 0
fi

# Local replacement refs must not silently change the tree behind the receipt.
export GIT_NO_REPLACE_OBJECTS=1
REV=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}") || exit 2
SHORT=${REV:0:12}
base="$ROOT/target/release-gate"
mkdir -p "$base" || exit 2
exec 9>"$base/$SHORT.lock" || exit 2
flock -n 9 || { echo "release-gate: already running for $SHORT" >&2; exit 2; }
attempt=$(mktemp -d "$base/$SHORT.XXXXXXXX") || exit 2
R="$attempt/receipt.txt"
# Archive the previous receipt too, including pre-attempt-format runs. Replace
# the public path with a non-green marker before doing any work for this run.
current="$base/$SHORT.txt"
if [[ -f $current ]]; then cp "$current" "$attempt/previous.txt" || exit 2; fi
snapshot() {
  printf '%s\n' "${lines[@]}" >"$attempt/current.tmp" || exit 2
  if ! cmp -s "$attempt/current.tmp" "$R"; then
    echo 'release-gate: receipt differs from recorded attempt; refusing publication' >&2
    exit 2
  fi
}
publish() {
  snapshot
  mv -fT "$attempt/current.tmp" "$current" || exit 2
}
tree=$(git rev-parse "$REV^{tree}") || exit 2
stamp=$(date -u +%FT%TZ) || exit 2
lines=("rev $REV" "tree $tree" "date $stamp" "attempt ${attempt##*/}")
printf '%s\n' "${lines[@]}" >"$R" || exit 2
publish

# Keep a parent-side record: a later check must not accidentally overwrite
# an earlier failure or change the identity of the tree being certified.
record() {
  lines+=("$1 rc=$2")
  printf '%s rc=%s\n' "$1" "$2" >>"$R" || exit 2
}

gate() { # name, dir, cmd...
  local name=$1 dir=$2; shift 2
  local log="$attempt/$name.log" rc
  echo "release-gate: running $name"
  (cd "$dir" && "$@") >"$log" 2>&1; rc=$?
  record "$name" "$rc"
  [[ $rc == 0 ]] || { tail -n 15 "$log"; echo "release-gate: $name rc=$rc (log $log)"; }
}

# A prior test can generate files or rewrite sources. Do not let those
# become evidence for the next gate. This is not a sandbox for hostile code.
local_gate() {
  local name=$1 dir; shift
  # Outside target/: tree walkers skip any path containing /target.
  dir=$(mktemp -d "${TMPDIR:-/tmp}/rk-release-$name.XXXXXXXX") || exit 2
  git archive "$REV" | tar -x -C "$dir" || exit 2
  # Even a pinned archive honors export-ignore, export-subst and local
  # attributes. Compare raw bytes (no Git clean filters) before execution.
  python3 -I scripts/check-revision-tree.py "$tree" "$dir" || exit 2
  echo "release-gate: $REV $name in clean archive $dir"
  gate "$name" "$dir" "$@"
}

local_gate light-gates ./scripts/light-gates.sh
# Pathless light-gates treats lint findings as warnings. A release must not.
local_gate syscall-panics python3 scripts/lint-syscall-panics.py
local_gate check-proof-wiring python3 scripts/check-proof-wiring.py
local_gate run-qemu ./scripts/run-qemu.sh
if [[ ${RELEASE_GATE_SKIP_CLOUD:-0} == 1 ]]; then
  record verify-verus skipped
  record kani-safety skipped
else
  gate verify-verus "$ROOT" env RK_NO_LAUNCH=1 scripts/cloud-qemu.sh --mem64 --rev "$REV" scripts/verify-verus.sh
  gate kani-safety "$ROOT" env RK_NO_LAUNCH=1 RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 --rev "$REV" scripts/kani-safety-harnesses.sh
fi

snapshot
if verdict "$attempt/current.tmp"; then
  color=GREEN
  status=0
else
  color=RED
  status=1
fi
lines+=("verdict $color")
echo "verdict $color" >>"$R" || exit 2
publish
echo "release-gate: $color $REV (receipt $R)"; exit "$status"
