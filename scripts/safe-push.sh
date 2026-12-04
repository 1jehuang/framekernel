#!/usr/bin/env bash
# Safe plumbing push for the shared checkout.
# Builds a commit on top of the CURRENT origin/main that changes ONLY the
# listed paths (taken from the working tree), shows the diff stat, and pushes.
# Never touches HEAD, the shared index, or other files.
#
# usage: scripts/safe-push.sh -m "message" path [path...]
#        add --dry-run to build and show the commit without pushing.
#        --since REV  (REQUIRED) the origin rev your edits started from. For
#        any listed path that origin changed after REV, your edits are
#        3-way merged (git merge-file) onto origin's current version instead
#        of overwriting it. Conflicts abort the push.
#        --allow-delete  permit removing files or >200 lines from one file.
#        --allow-revert  permit a change that undoes recent commits (see
#        scripts/stale-guard.py: refuses trees that drop most of a recent
#        commit's new lines and bring back the lines it replaced, the
#        stale-tree overwrite of 9517e9e, 72ca6bd, 2c31e99, b66c11e).
#
# usage: scripts/safe-push.sh --sha COMMIT [--tree TREE] [--dry-run] [--allow-delete]
#
# hal Kani gate: a push whose tree changes crates/hal is refused unless
# scripts/gate-hal-kani.sh stamped that exact crates/hal tree (every hal
# `#[kani::proof]` passed on the cloud runner). Override only for an emergency
# with --skip-hal-kani "reason" (printed, and recorded in the commit trailer
# for path pushes).
#
#        Push an already-built (and gated) commit as-is, never reading the
#        worktree. COMMIT must have exactly one parent == current origin/main
#        (rebase and re-gate if main moved) and, with --tree, that exact tree.
set -euo pipefail
hal_kani_ok() { # $1 base, $2 commit-or-tree
  local h; h=$(git rev-parse "$2:crates/hal" 2>/dev/null || true)
  [ "$h" = "$(git rev-parse "$1:crates/hal" 2>/dev/null || true)" ] && return 0
  [ -n "$skipkani" ] && { echo "WARNING: hal Kani gate skipped: $skipkani"; return 0; }
  [ -f "$(git rev-parse --git-common-dir)/rk-gates/hal-kani/$h" ] && { echo "hal Kani gate: stamped ($h)"; return 0; }
  echo "REFUSING: crates/hal changed but hal tree $h has no Kani stamp. Run scripts/gate-hal-kani.sh <commit> (cloud) first."
  return 1
}
skipkani=""
msg=""; dry=0; allowdel=0; allowrev=0; since=""; paths=(); sha=""; wanttree=""
while [ $# -gt 0 ]; do
  case "$1" in
    --sha) sha="$2"; shift 2 ;;
    --tree) wanttree="$2"; shift 2 ;;
    -m) msg="$2"; shift 2 ;;
    --dry-run) dry=1; shift ;;
    --since) since="$2"; shift 2 ;;
    --allow-delete) allowdel=1; shift ;;
    --allow-revert) allowrev=1; shift ;;
    --skip-hal-kani) skipkani="$2"; shift 2 ;;
    *) paths+=("$1"); shift ;;
  esac
done
if [ -n "$sha" ]; then
  [ -z "$msg$since" ] && [ ${#paths[@]} -eq 0 ] || { echo "--sha takes no -m/--since/paths" >&2; exit 2; }
  cd "$(git rev-parse --show-toplevel)"
  c=$(git rev-parse --verify "$sha^{commit}")
  git fetch -q origin main
  base=$(git rev-parse origin/main)
  parents=$(git rev-list --parents -n1 "$c" | cut -d' ' -f2-)
  [ "$parents" = "$base" ] || { echo "REFUSING: parent of $c is '$parents', origin/main is $base. Rebase and re-gate."; exit 1; }
  tree=$(git rev-parse "$c^{tree}")
  [ -z "$wanttree" ] || [ "$tree" = "$(git rev-parse --verify "$wanttree^{tree}")" ] \
    || { echo "REFUSING: tree of $c is $tree, not the gated $wanttree"; exit 1; }
  echo "== diff --stat origin/main ($base) vs $c:"
  git diff --stat "$base" "$c"
  dels=$(git diff --numstat "$base" "$c" | awk '$2>200{print $3" (-"$2")"}')
  [ -z "$dels" ] || [ $allowdel = 1 ] || { echo "REFUSING: >200 deleted lines in: $dels (pass --allow-delete if intended)"; exit 1; }
  [ $allowrev = 1 ] || git show origin/main:scripts/stale-guard.py | python3 - "$base" "$c" || exit 1
  hal_kani_ok "$base" "$c" || exit 1
  [ $dry = 1 ] && { echo "dry run, not pushed"; exit 0; }
  # Not a force push: a racing push makes this fail, never overwrites.
  git push -q origin "$c:refs/heads/main" && { echo "pushed $c"; exit 0; }
  echo "push rejected (origin moved?): rebase, re-gate, retry" >&2; exit 1
fi
[ -n "$msg" ] && [ -n "$since" ] && [ ${#paths[@]} -gt 0 ] || { echo "usage: $0 -m msg --since REV [--dry-run] path..." >&2; exit 2; }
since=$(git rev-parse --verify "$since^{commit}")
cd "$(git rev-parse --show-toplevel)"
for attempt in 1 2 3; do
  git fetch -q origin main
  base=$(git rev-parse origin/main)
  idx=$(mktemp); trap 'rm -f "$idx"' EXIT
  GIT_INDEX_FILE=$idx git read-tree "$base"
  tmpd=$(mktemp -d)
  for p in "${paths[@]}"; do
    if [ ! -e "$p" ]; then
      [ $allowdel = 1 ] || { echo "REFUSING: $p missing in worktree (stale tree?). Pass --allow-delete if intended."; exit 1; }
      GIT_INDEX_FILE=$idx git update-index --force-remove -- "$p"; continue; fi
    if git cat-file -e "$since:$p" 2>/dev/null && git cat-file -e "$base:$p" 2>/dev/null \
       && [ "$(git rev-parse "$since:$p")" != "$(git rev-parse "$base:$p")" ]; then
      # origin moved this file since you started: merge, don't overwrite.
      git show "$since:$p" > "$tmpd/base"; git show "$base:$p" > "$tmpd/theirs"; cp "$p" "$tmpd/ours"
      if ! git merge-file -q "$tmpd/ours" "$tmpd/base" "$tmpd/theirs"; then
        echo "REFUSING: $p conflicts with origin changes since $since. Merge by hand."; exit 1; fi
      blob=$(git hash-object -w "$tmpd/ours")
      mode=$(git ls-tree "$base" -- "$p" | awk '{print $1}')
      GIT_INDEX_FILE=$idx git update-index --add --cacheinfo "$mode,$blob,$p"
      echo "merged $p onto origin (changed since $since)"
    else
      GIT_INDEX_FILE=$idx git update-index --add -- "$p"
    fi
  done
  tree=$(GIT_INDEX_FILE=$idx git write-tree)
  changed=$(git diff --name-only "$base" "$tree")
  [ -n "$changed" ] || { echo "nothing to commit vs origin/main"; exit 0; }
  # Every changed path must be one the caller listed.
  bad=$(comm -23 <(echo "$changed" | sort) <(printf '%s\n' "${paths[@]}" | sort) || true)
  [ -z "$bad" ] || { echo "REFUSING: unexpected paths changed:"; echo "$bad"; exit 1; }
  echo "== diff --stat origin/main ($base) vs new tree:"
  git diff --stat "$base" "$tree"
  dels=$(git diff --numstat "$base" "$tree" | awk '$2>200{print $3" (-"$2")"}')
  [ -z "$dels" ] || [ $allowdel = 1 ] || { echo "REFUSING: >200 deleted lines in: $dels (pass --allow-delete if intended)"; exit 1; }
  [ $allowrev = 1 ] || git show origin/main:scripts/stale-guard.py | python3 - "$base" "$tree" || exit 1
  hal_kani_ok "$base" "$tree" || [ $dry = 1 ] || exit 1
  [ -z "$skipkani" ] || ! [ "$(git rev-parse "$tree:crates/hal")" != "$(git rev-parse "$base:crates/hal")" ] || msg="$msg

hal-kani-skipped: $skipkani"
  c=$(git commit-tree "$tree" -p "$base" -m "$msg")
  echo "commit $c"
  [ $dry = 1 ] && { echo "dry run, not pushed"; exit 0; }
  if git push -q origin "$c:refs/heads/main"; then echo "pushed $c"; exit 0; fi
  echo "push raced, retrying on new origin/main"
done
echo "push failed 3 times" >&2; exit 1
