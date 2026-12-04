#!/usr/bin/env bash
# Race-free commit for agents sharing one checkout.
# Commits ONLY the given paths on top of fresh origin/main using a private
# index, then pushes. Never touches the shared index, HEAD or other files.
#
# Usage: scripts/commit-paths.sh [--base SHA] "message" path...
#
# --base SHA (or RK_BASE=SHA): the origin/main commit your edits started
# from (e.g. the sha you `git archive`d). If origin/main changed a path since
# BASE, your edits are 3-way merged onto the new version instead of
# overwriting it; a conflict aborts. Without a base, a path whose working
# copy would revert someone else's newer commit is refused.
set -euo pipefail
base_arg=${RK_BASE:-}
if [ "${1:-}" = "--base" ]; then base_arg=$2; shift 2; fi
msg=$1; shift
case "$msg" in -*) echo "message looks like a flag ($msg); usage: $0 [--base SHA] msg path..." >&2; exit 2;; esac
[ $# -gt 0 ] || { echo "usage: $0 [--base SHA] msg path..." >&2; exit 2; }
tmpd=$(mktemp -d); trap 'rm -rf "$tmpd"' EXIT
for attempt in 1 2 3 4 5; do
  git fetch -q origin main
  head=$(git rev-parse origin/main)
  idx=$tmpd/index; rm -f "$idx"
  GIT_INDEX_FILE=$idx git read-tree "$head"
  for p in "$@"; do
    if [ ! -e "$p" ]; then GIT_INDEX_FILE=$idx git rm -q --cached --ignore-unmatch -r -- "$p"; continue; fi
    if [ -d "$p" ]; then GIT_INDEX_FILE=$idx git add -f -- "$p"; continue; fi
    content=$p
    if [ -n "$base_arg" ] && git cat-file -e "$base_arg:$p" 2>/dev/null && git cat-file -e "$head:$p" 2>/dev/null \
       && ! git diff --quiet "$base_arg" "$head" -- "$p"; then
      git show "$base_arg:$p" > "$tmpd/base"; git show "$head:$p" > "$tmpd/theirs"; cp "$p" "$tmpd/ours"
      if ! git merge-file -q "$tmpd/ours" "$tmpd/base" "$tmpd/theirs"; then
        echo "CONFLICT: $p changed on origin since $base_arg; merge by hand" >&2; exit 3; fi
      echo "merged newer origin changes into $p" >&2
      content=$tmpd/ours
    elif [ -z "$base_arg" ] && git cat-file -e "$head:$p" 2>/dev/null; then
      # No base: refuse if origin's latest change to p is not in our view,
      # i.e. our file lacks lines origin added since the shared HEAD.
      lb=$(git merge-base HEAD "$head" 2>/dev/null || true)
      if [ -n "$lb" ] && ! git diff --quiet "$lb" "$head" -- "$p"; then
        git show "$lb:$p" > "$tmpd/base" 2>/dev/null || : > "$tmpd/base"
        git show "$head:$p" > "$tmpd/theirs"; cp "$p" "$tmpd/ours"
        if ! git merge-file -q "$tmpd/ours" "$tmpd/base" "$tmpd/theirs"; then
          echo "REFUSED: $p changed on origin; pass --base <sha you started from>" >&2; exit 3; fi
        content=$tmpd/ours
      fi
    fi
    blob=$(git hash-object -w -- "$content")
    mode=100644; [ -x "$p" ] && mode=100755
    GIT_INDEX_FILE=$idx git update-index --add --cacheinfo "$mode,$blob,$p"
  done
  tree=$(GIT_INDEX_FILE=$idx git write-tree)
  [ "$tree" = "$(git rev-parse "$head^{tree}")" ] && { echo "nothing to commit"; exit 0; }
  c=$(git commit-tree "$tree" -p "$head" -m "$msg")
  if git push -q origin "$c:refs/heads/main"; then
    git update-ref refs/remotes/origin/main "$c"
    echo "pushed $c"; exit 0
  fi
  echo "push raced, retry $attempt" >&2; sleep $((attempt * 2))
done
exit 1
