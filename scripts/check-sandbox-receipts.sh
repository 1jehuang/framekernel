#!/usr/bin/env bash
# Workload evidence, not authentication of the shared serial console.
set -eu
awk '
  BEGIN { need["46-mount-ns"]; need["46-orphan-teardown"]; need["46-proc-fd-display"]; need["46-proc-task-dirs"]; need["46-rooted-handle"]; need["47-bwrap"] }
  { sub(/\r$/, ""); for (id in need) if ($0 == "[rust-kernel] scripted acceptance " id " passed") need[id]++ }
  END { for (id in need) if (need[id] != 1) {
    print (need[id] ? "Duplicate sandbox receipt: " : "Missing sandbox receipt: ") id > "/dev/stderr"; bad=1
  }; exit bad+0 }
' "${1:?expected serial log}"
