#!/usr/bin/env bash
# Mutation gate for the exhaustive host sweep of production
# `MountTable::resolve_with` (crates/kernel/src/mounts.rs,
# `resolve_containment_sweep`). Base must pass; every mutant must be KILLED.
# usage: scripts/resolve-containment-mutants.sh   (host only, hosted justrust)
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/.."
F=crates/kernel/src/mounts.rs
orig=$(mktemp); cp $F "$orig"; trap 'cp "$orig" $F; rm -f "$orig"' EXIT
run() { justrust test -p kernel --lib resolve_containment_sweep >"$1" 2>&1; }
rc=0
run /tmp/rk-resolve-base.log && echo "BASE OK" || { echo "BASE FAIL"; exit 1; }
mut() { # name old new
  cp "$orig" $F
  python3 - "$F" "$2" "$3" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read(); assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  if run /tmp/rk-resolve-$1.log; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut no_private_filter '        if m.kind != Kind::Tmpfs && is_under(&backing, PRIVATE_ROOT) {' '        if false {'
mut tmpfs_filter_inverted '        if m.kind != Kind::Tmpfs && is_under(&backing, PRIVATE_ROOT) {' '        if m.kind == Kind::Tmpfs && is_under(&backing, PRIVATE_ROOT) {'
mut shortest_cover '            if is_under(path, &m.target) && m.target.len() >= best_len {' '            if is_under(path, &m.target) {'
mut unstripped_join '        let backing = join_under(source, strip(path, &m.target));' '        let backing = join_under(source, path);'
mut stale_source_name '            Some(id) => name(id).ok_or(-ENOENT)?,' '            Some(id) => name(id).unwrap_or(&m.source),'
mut ignore_under '            if is_under(path, &m.target) && m.target.len() >= best_len {' '            if m.target.len() >= best_len {'
exit $rc
