#!/usr/bin/env bash
# Mutation gate for the exhaustive host sweep of production
# `MountTable::resolve_with` (crates/kernel/src/mounts.rs,
# `resolve_containment_sweep`). Base must pass; every mutant must be KILLED.
# usage: scripts/resolve-containment-mutants.sh   (host only, hosted justrust)
set -u
source "$(dirname "${BASH_SOURCE[0]}")/lib/mutant-scratch.sh"; mutant_scratch_enter
# The covering/backing/private-store logic moved into the Verus-verified
# crates/kernel/src/mount_path.rs (88e9501e); mutants target it there.
F=crates/kernel/src/mounts.rs P=crates/kernel/src/mount_path.rs
L="$MUTANT_SCRATCH/.mut"; mkdir -p "$L"
cp $F "$L/mounts.rs"; cp $P "$L/mount_path.rs"
restore() { cp "$L/mounts.rs" $F; cp "$L/mount_path.rs" $P; }
run() { justrust test -p kernel --lib resolve_containment_sweep >"$1" 2>&1; }
rc=0
run "$L/base.log" && echo "BASE OK" || { echo "BASE FAIL"; tail -20 "$L/base.log"; exit 1; }
mut() { # name file old new
  restore
  python3 - "$2" "$3" "$4" <<'PY2' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read(); assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY2
  if run "$L/$1.log"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
COVER='        if is_under_bytes(path, t) && t.len() >= best_len {'
PRIV='    if !tmpfs && is_under_bytes(bytes_of(&backing), private_bytes()) {'
mut no_private_filter $P "$PRIV" '    if false {'
mut tmpfs_filter_inverted $P "$PRIV" '    if tmpfs && is_under_bytes(bytes_of(&backing), private_bytes()) {'
mut shortest_cover $P "$COVER" '        if is_under_bytes(path, t) {'
mut unstripped_join $P '        Join::Concat => string_concat(string_from(source), rest),' '        Join::Concat => string_concat(string_from(source), path),'
mut stale_source_name $F '            Some(id) => name(id).ok_or(-ENOENT)?,' '            Some(id) => name(id).unwrap_or(&m.source),'
mut ignore_under $P "$COVER" '        if t.len() >= best_len {'
exit $rc
