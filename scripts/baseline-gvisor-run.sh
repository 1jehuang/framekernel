#!/usr/bin/env bash
# In-host gVisor baseline: run rk-bench-runner inside runsc over an extracted
# rootfs-tar directory, pinned to one CPU (taskset), once per platform.
# usage (root): baseline-gvisor-run.sh ROOTFS_DIR RUNNER RUNSC SAMPLES "systrap kvm"
# Stock runsc flags except --network=none; version and flags are logged.
set -euo pipefail
RFS=$(realpath "$1"); RUNNER=$2; RUNSC=$3; SAMPLES=$4; PLATFORMS=${5:-systrap}
CPU=${BENCH_CPU:-2}
install -m755 "$RUNNER" "$RFS/rk-bench-runner"
mkdir -p "$RFS/proc" "$RFS/dev" "$RFS/tmp"
for p in $PLATFORMS; do
  tag="gvisor-$p-bench"
  if [[ $p == kvm && ! -w /dev/kvm ]]; then echo "[$tag] SKIP: no /dev/kvm"; continue; fi
  b=$(mktemp -d); cd "$b"
  "$RUNSC" spec --cwd / -- /rk-bench-runner "$tag" "$SAMPLES"
  python3 - "$RFS" <<'PY'
import json,sys
c=json.load(open("config.json"))
c["root"]={"path":sys.argv[1],"readonly":False}
c["process"]["terminal"]=False
c["process"]["user"]={"uid":0,"gid":0}
# Same privileges as the AL2023 chroot baseline (root with full caps).
allc=["CAP_"+n for n in "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE NET_RAW SYS_CHROOT SYS_ADMIN MKNOD AUDIT_WRITE SETFCAP".split()]
c["process"]["capabilities"]={k:allc for k in ("bounding","effective","permitted","inheritable","ambient")}
json.dump(c,open("config.json","w"))
PY
  echo "[$tag] runsc $("$RUNSC" --version | head -1) flags: --platform=$p --network=none taskset -c $CPU"
  taskset -c "$CPU" "$RUNSC" --root "$b/state" --platform="$p" --network=none run --bundle "$b" "rk-$p-$$" </dev/null || echo "[$tag] runsc exit $?"
  cd /; "$RUNSC" --root "$b/state" delete -force "rk-$p-$$" >/dev/null 2>&1 || true
  rm -rf "$b" 2>/dev/null || true
done
