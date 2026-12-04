#!/usr/bin/env bash
# Race-free commit for agents sharing one checkout.
# Commits ONLY the given paths (their working-tree content) on top of fresh
# origin/main using a private index, then pushes. Never touches the shared
# index, HEAD or other files' working-tree state.
# Usage: scripts/commit-paths.sh "message" path...
set -euo pipefail
msg=$1; shift
[ $# -gt 0 ] || { echo "usage: $0 msg path..." >&2; exit 2; }
for attempt in 1 2 3 4 5; do
  git fetch -q origin main
  base=$(git rev-parse origin/main)
  idx=$(mktemp); trap 'rm -f "$idx"' EXIT
  GIT_INDEX_FILE=$idx git read-tree "$base"
  for p in "$@"; do
    if [ -e "$p" ]; then GIT_INDEX_FILE=$idx git add -f -- "$p"
    else GIT_INDEX_FILE=$idx git rm -q --cached --ignore-unmatch -r -- "$p"; fi
  done
  tree=$(GIT_INDEX_FILE=$idx git write-tree)
  [ "$tree" = "$(git rev-parse "$base^{tree}")" ] && { echo "nothing to commit"; exit 0; }
  c=$(git commit-tree "$tree" -p "$base" -m "$msg")
  if git push -q origin "$c:refs/heads/main"; then
    # Fast-forward local main ref only if it was at an ancestor (no checkout change).
    git update-ref refs/remotes/origin/main "$c"
    echo "pushed $c"; exit 0
  fi
  echo "push raced, retry $attempt" >&2; sleep $((attempt * 2))
done
exit 1
