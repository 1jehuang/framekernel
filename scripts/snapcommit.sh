#!/usr/bin/env bash
# TEMP (not committed): dangling commit = origin/main + given paths (path or path=srcfile).
set -euo pipefail
cd "$(dirname "$0")/.."
idx=$(mktemp)
export GIT_INDEX_FILE=$idx
git read-tree origin/main
for a in "$@"; do
  if [[ $a == *=* ]]; then
    m=100644; [[ -x "${a#*=}" ]] && m=100755
    h=$(git hash-object -w "${a#*=}"); git update-index --add --cacheinfo $m,"$h","${a%%=*}"
  else git add -- "$a"; fi
done
t=$(git write-tree)
git commit-tree "$t" -p origin/main -m "scratch"
