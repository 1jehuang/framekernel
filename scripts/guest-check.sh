#!/usr/bin/env bash
# Build-only guest gate for one exact commit: exports COMMIT (never the
# worktree), builds the usertests, and checks boot-uefi for
# x86_64-unknown-uefi (the guest target safe-push used to never compile;
# 5ecd4a7 broke it with a host-clean build). On pass records the commit in
# $(git-common-dir)/rk-gates/<tree> (keyed by TREE: the same tree rebuilt on
# a new parent after a push race needs no re-gate; any tree change does).
# Commits that change only docs/ or *.md vs their parent skip the build but
# still get a record.
# usage: scripts/guest-check.sh [COMMIT]   (default HEAD)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
c=$(git rev-parse --verify "${1:-HEAD}^{commit}")
gates="$(git rev-parse --path-format=absolute --git-common-dir)/rk-gates"
mkdir -p "$gates"
t=$(git rev-parse "$c^{tree}")
if git rev-parse -q --verify "$c^1" >/dev/null; then
  nondoc=$(git diff --name-only "$c^1" "$c" | grep -Ev '^docs/|\.md$' || true)
  if [ -z "$nondoc" ]; then
    printf 'docs-only %s tree=%s at=%s\n' "$c" "$t" "$(date -u +%FT%TZ)" >> "$gates/$t"
    echo "guest-check pass (docs-only, build skipped) $c"; exit 0
  fi
fi
d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/rk-guest-check.XXXX"); trap 'rm -rf "$d"' EXIT
git archive "$c" | tar -x -C "$d"
cd "$d"
# Shared warm cache keeps this to seconds; the export path stays fixed per run.
export CARGO_TARGET_DIR="${RK_GATE_TARGET:-$HOME/.cache/rk-gates/target}"
./scripts/build-usertests.sh >"$d/usertests.log" 2>&1 || { tail -30 "$d/usertests.log"; echo "guest-check FAIL (usertests) $c"; exit 1; }
# build-usertests writes ELFs into the export's target/, which include_bytes! reads.
if ! rustup run stable cargo check -q -p boot-uefi --target x86_64-unknown-uefi 2>"$d/check.log"; then
  grep -E -A12 '^error' "$d/check.log" | head -60; echo "guest-check FAIL (boot-uefi) $c"; exit 1
fi
printf 'guest-check pass %s tree=%s at=%s\n' "$c" "$t" "$(date -u +%FT%TZ)" >> "$gates/$t"
echo "guest-check pass $c"
