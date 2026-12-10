#!/usr/bin/env bash
# Kani mutation gate for the P1 tenant-reach harnesses:
#   mounts.rs     prove_resolve_with_contained_symbolic, prove_resolve_private_store_only_via_tmpfs
#   unix_sys.rs   prove_names_only_reach_same_ns (AF_UNIX connect/sendto, so SCM_RIGHTS)
#   ownership.rs  prove_self_signal_only_reaches_own_threads (kill/tkill/tgkill), prove_sigqueueinfo_self_only_reaches_caller (rt_sigqueueinfo)
# Runs on a SCRATCH copy (git archive HEAD), never the shared tree. Base must pass; every mutant must be KILLED.
# usage: scripts/kani-tenant-reach-mutants.sh   (justrust hosted)
set -u
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
S=${JCODE_SCRATCH_DIR:-/tmp}/rk-tenant-reach-$$
mkdir -p "$S" && trap 'rm -rf "$S"' EXIT
(cd "$root" && git archive HEAD) | tar -x -C "$S"
FILES=(crates/kernel/src/mounts.rs crates/kernel/src/linux_abi/unix_sys.rs crates/kernel/src/ownership.rs)
cd "$S"
if command -v justrust >/dev/null 2>&1; then KANI=(justrust verify); else KANI=(cargo kani); fi
run() { local log=$1; shift; local a=(); for h in "$@"; do a+=(--harness "$h"); done
  "${KANI[@]}" -p kernel --lib "${a[@]}" >"$log" 2>&1; }
MOUNT=(prove_resolve_with_contained_symbolic prove_resolve_private_store_only_via_tmpfs)
UNIX=(prove_names_only_reach_same_ns)
SIG=(prove_self_signal_only_reaches_own_threads prove_sigqueueinfo_self_only_reaches_caller)
rc=0
run "$S/base.log" "${MOUNT[@]}" "${UNIX[@]}" "${SIG[@]}" && echo "BASE OK" || { echo "BASE FAIL"; tail -30 "$S/base.log"; exit 1; }
for f in "${FILES[@]}"; do cp "$S/$f" "$S/$f.orig"; done
mut() { # name file harness-group old new
  local name=$1 f=$2 grp=$3; shift 3
  cp "$S/$f.orig" "$S/$f"
  python3 - "$S/$f" "$1" "$2" <<'PY' || { echo "$name APPLY-FAILED"; rc=1; return; }
import sys
p,a,b=sys.argv[1:]; s=open(p).read(); assert a in s, a; s=s.replace(a,b,1); open(p,'w').write(s)
PY
  local -n hs=$grp
  if run "$S/$name.log" "${hs[@]}"; then echo "$name SURVIVED"; rc=1
  elif grep -q "FAILED (proof failure)" "$S/$name.log"; then echo "$name KILLED"
  else echo "$name INCONCLUSIVE (OOM/timeout, see log)"; rc=1; fi
  cp "$S/$f.orig" "$S/$f"
}
M=crates/kernel/src/mounts.rs
mut no_private_filter $M MOUNT '        if m.kind != Kind::Tmpfs && is_under(&backing, PRIVATE_ROOT) {' '        if false {'
mut shortest_cover $M MOUNT '            if is_under(path, &m.target) && m.target.len() >= best_len {' '            if is_under(path, &m.target) {'
mut ignore_under $M MOUNT '            if is_under(path, &m.target) && m.target.len() >= best_len {' '            if m.target.len() >= best_len {'
mut unstripped_join $M MOUNT '        let backing = join_under(source, strip(path, &m.target));' '        let backing = join_under(source, path);'
mut stale_source_name $M MOUNT '            Some(id) => name(id).ok_or(-ENOENT)?,' '            Some(id) => name(id).unwrap_or(&m.source),'
mut no_normalize_check $M MOUNT '        if !is_normalized(path) {' '        if path.is_empty() {'
U=crates/kernel/src/linux_abi/unix_sys.rs
mut names_any_ns $U UNIX '    e.filter(|e| e.ns == ns)' '    e'
mut names_ns_inverted $U UNIX '    e.filter(|e| e.ns == ns)' '    e.filter(|e| e.ns != ns || ns == 0)'
O=crates/kernel/src/ownership.rs
mut kill_any_pid $O SIG '            if !(target == 0 || target as i64 == pid || target as i64 == vpid) {' '            if false {'
mut tgkill_any_tgid $O SIG '            if tgid != pid && tgid != vpid {' '            if tgid != pid && tgid == vpid {'
mut foreign_thread $O SIG '    if !own_thread(tid.unwrap_or(active_tid)) {' '    if !own_thread(active_tid) {'
mut sig_zero $O SIG '    if !(1..=64).contains(&sig) {' '    if sig > 64 {'
mut kill_drops_global_pid $O SIG '            if !(target == 0 || target as i64 == pid || target as i64 == vpid) {' '            if !(target == 0 || target as i64 == vpid) {'
mut kill_thread_directed $O SIG '            (a2, None)' '            (a2, Some(active_tid))'
exit $rc
