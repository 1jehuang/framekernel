#!/usr/bin/env bash
# Advisory only: a guest can write arbitrary serial text. Never mark a pass.
set -eu
awk '/Node probe failed:/ && /Check failed: 12 ==/ && /OS::SetPermissions/ && /SetPermissionsOnExecutableMemoryChunk/ {
  print "Node JIT code-page permission failure: launch /bin/node --jitless script.js. Do not enable writable executable pages."
  exit
}' "${1:?expected serial log}"
