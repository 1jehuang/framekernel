#!/usr/bin/env bash
# Model-check the TLA+ specs in docs/tla/ with TLC.
#
# Never run this on the laptop: it is memory/CPU heavy. Use the cloud runner:
#   scripts/cloud-qemu.sh --mem64 --dirty scripts/verify-tla.sh [cfg-name...]
#
# Each docs/tla/cfg/<name>.cfg names its module by prefix:
#   tlb_*  -> TlbShootdown.tla, snap_* -> SnapshotFork.tla,
#   xfer_* -> ExportImport.tla
# A cfg whose first line contains "EXPECT VIOLATION" is a mutation check: it
# passes only if TLC finds an invariant violation (proves the invariant bites).
# Exit 0 iff every config met its expectation. Logs go to $JOB_OUT (or
# target/tla/) as <name>.log.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLA_VER=v1.8.0
TLA_URL="https://github.com/tlaplus/tlaplus/releases/download/${TLA_VER}/tla2tools.jar"
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/rk-tla"
OUT="${JOB_OUT:-$ROOT/target/tla}"
mkdir -p "$CACHE" "$OUT"

# A private Temurin JRE in the cache (no sudo, no package manager).
JAVA=java
if ! command -v java >/dev/null 2>&1; then
  JRE="$CACHE/jre17"
  if [[ ! -x "$JRE/bin/java" ]]; then
    echo "[verify-tla] fetching a JRE" >&2
    arch=$(uname -m); [[ $arch == x86_64 ]] && arch=x64
    rm -rf -- "$CACHE/jre17.tmp"; mkdir -p "$CACHE/jre17.tmp"
    curl -fsSL "https://api.adoptium.net/v3/binary/latest/17/ga/linux/${arch}/jre/hotspot/normal/eclipse" \
      | tar -xz -C "$CACHE/jre17.tmp" --strip-components=1
    rm -rf -- "$JRE"; mv "$CACHE/jre17.tmp" "$JRE"
  fi
  JAVA="$JRE/bin/java"
fi
JAR="$CACHE/tla2tools-${TLA_VER}.jar"
if [[ ! -s "$JAR" ]]; then
  curl -fsSL -o "$JAR.tmp" "$TLA_URL"
  mv "$JAR.tmp" "$JAR"
fi

WORKERS="${TLC_WORKERS:-$(nproc)}"
HEAP="${TLC_HEAP:-48g}"
cd "$ROOT/docs/tla"
if [[ $# -gt 0 ]]; then names=("$@"); else
  names=(); for f in cfg/*.cfg; do names+=("$(basename "$f" .cfg)"); done
fi

fail=0
printf '%-22s %-10s %-14s %-14s %-8s %s\n' config result generated distinct depth secs | tee "$OUT/summary.txt"
for n in "${names[@]}"; do
  cfg="cfg/$n.cfg"
  case "$n" in
    tlb_*) mod=TlbShootdown ;;
    snap_*) mod=SnapshotFork ;;
    xfer_*) mod=ExportImport ;;
    *) echo "[verify-tla] unknown prefix: $n" >&2; fail=1; continue ;;
  esac
  expect_bad=0; head -1 "$cfg" | grep -q "EXPECT VIOLATION" && expect_bad=1
  meta="$(mktemp -d)"
  t0=$(date +%s)
  set +e
  "$JAVA" -XX:+UseParallelGC -Xmx"$HEAP" -cp "$JAR" tlc2.TLC \
    -workers "$WORKERS" -deadlock -cleanup -metadir "$meta" \
    -config "$cfg" "$mod.tla" > "$OUT/$n.log" 2>&1
  rc=$?
  set -e
  secs=$(( $(date +%s) - t0 ))
  rm -rf -- "$meta"
  gen=$(grep -oE '^[0-9,]+ states generated' "$OUT/$n.log" | tail -1 | awk '{print $1}')
  dis=$(grep -oE '[0-9,]+ distinct states found' "$OUT/$n.log" | tail -1 | awk '{print $1}')
  dep=$(grep -oE 'depth of the complete state graph search is [0-9]+' "$OUT/$n.log" | awk '{print $NF}')
  viol=0; grep -q "is violated" "$OUT/$n.log" && viol=1
  if [[ $expect_bad == 1 ]]; then
    if [[ $viol == 1 ]]; then res=VIOL-OK; else res=NO-VIOL!; fail=1; fi
  else
    if [[ $rc == 0 && $viol == 0 ]]; then res=PASS; else res=FAIL; fail=1; fi
  fi
  printf '%-22s %-10s %-14s %-14s %-8s %s\n' "$n" "$res" "${gen:--}" "${dis:--}" "${dep:--}" "$secs" | tee -a "$OUT/summary.txt"
  if [[ $res == FAIL || $res == VIOL-OK ]]; then
    grep -E "is violated|^Error|^State [0-9]+:|^/\\\\|^Parse|Semantic|line [0-9]+" "$OUT/$n.log" | head -80 || true
  fi
done
exit $fail
