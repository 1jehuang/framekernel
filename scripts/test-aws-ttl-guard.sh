#!/usr/bin/env bash
# Exercise the real guard against a scripted EC2 CLI; no credentials or network.
set -eu
guard="$(dirname "$0")/aws-ttl-guard.sh"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
export PATH="$d:$PATH" TRACE="$d/actions" AWS_GUARD_LOG="$d/guard.log"
printf '#!/bin/sh\nexit 0\n' > "$d/sleep"
printf '#!/bin/sh\nprintf "1 2\\n"\n' > "$d/seq"
cat > "$d/aws" <<'SH'
#!/bin/sh
case "$*" in
  *State.Name*) if grep -qx terminate-instances "$TRACE"; then echo shutting-down; else echo running; fi;;
  *rk:test*) echo framekernel;;
  *jcode:managed*)
    case "$*" in *'length('*) ;; *) exit 2;; esac
    case "$MODE" in unavailable) exit 1;; malformed) echo None;; empty) :;; managed) echo 1;; eligible) echo 0;; esac;;
  *) echo "$2" >> "$TRACE";;
esac
SH
chmod +x "$d"/{aws,sleep,seq}
for mode in unavailable malformed empty managed eligible; do
  : > "$TRACE"
  rc=0; MODE="$mode" bash "$guard" test i-test 1 ami-test snap-test || rc=$?
  if [[ "$mode" == eligible ]]; then
    [[ $rc == 0 && $(cat "$TRACE") == $'terminate-instances\nderegister-image\ndelete-snapshot' ]]
  else
    [[ $rc == 1 && ! -s "$TRACE" ]]
  fi
done
