#!/usr/bin/env bash
# Workload evidence, not authentication of the shared serial console.
set -eu
awk '
  BEGIN { need["46-proc-fd-display"]; need["46-proc-fd-display"]; need["46-proc-task-dirs"]; need["46-rooted-handle"]; need["47-bwrap"] }
  { sub(/\r$/, ""); for (id in need) if ($0 == "[rust-kernel] scripted acceptance " id " passed") delete need[id] }
  END { missing=0; for (id in need) { print "Missing sandbox receipt: " id > "/dev/stderr"; missing=1 }; exit missing }
' "${1:?expected serial log}"
