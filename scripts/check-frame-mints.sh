#!/usr/bin/env bash
# check-frame-mints: P0.1 capability closure for PhysFrame/SharedFrame.
# Outside `hal`, frames cannot be built at all (private fields + compile_fail
# doctests in mm.rs). Inside `hal`, only `mm` can call `from_raw`/`alias`
# (private), and every other mint goes through a named constructor that is
# allowed only in the files listed here. Fails on any new mint site.
set -u
cd "$(dirname "$0")/.."
H=crates/hal/src
fail=0
allow() { # name, allowed-files regex
  local bad
  bad=$(grep -rln --include='*.rs' "$1" "$H" | grep -vE "^$H/($2)\.rs$" || true)
  if [[ -n $bad ]]; then echo "frame mint '$1' used outside allowed files: $bad"; fail=1; fi
}
allow 'PhysFrame::from_cleared_leaf\|fn from_cleared_leaf' 'mm|paging'
allow 'SharedFrame::from_shared_leaf\|fn from_shared_leaf' 'mm|paging'
allow 'forged_for_selftest' 'mm|paging|heap_guard_selftest'
allow 'PhysFrame::placeholder\|fn placeholder' 'mm|pagebuf|nvme|e1000|ena'
# No struct-literal construction outside mm (private fields make it a
# compile error anyway; this keeps the reason visible).
allow 'PhysFrame *{ *addr\|SharedFrame *{ *addr' 'mm'
(( fail )) && exit 1
echo "frame mints: OK (closed set)"
