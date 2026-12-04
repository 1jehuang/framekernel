#!/usr/bin/env bash
# Bounded syzkaller campaign against rust-kernel (blind mode: programs come
# from syz-mutate restricted to fuzz/syzkaller/enabled.txt, run as guest user
# processes by syz_driver; crashes are detected from the serial console).
# Programs run in batches, one boot per batch, so a kernel crash costs one
# batch and pinpoints the program (the last `SYZ BEGIN` before the panic).
# Cloud runner only:
#   scripts/cloud-qemu.sh --dirty scripts/run-qemu-syz.sh [batches] [per-batch] [first-seed]
# Writes $JOB_OUT/{syz-report.txt,crashes/<prog>.{syz,c,log}}.
# Also reports per-syscall coverage (calls reached / succeeded at least once).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
. "$ROOT/scripts/syz-common.sh"
B="${1:-4}"; PER="${2:-150}"; SEED="${3:-1000}"
RUN="${SYZ_RUN_DIR:-$ROOT/target/syz-run}"
OUT="${JOB_OUT:-$RUN/out}"; mkdir -p "$OUT/crashes"
rm -rf "$RUN/b"; mkdir -p "$RUN/b"
REPORT="$OUT/syz-report.txt"; : > "$REPORT"
fail=0
for ((i = 0; i < B; i++)); do
  s=$((SEED + i * PER)); g="$RUN/b/$i"
  "$ROOT/scripts/syz-gen.sh" "$g/gen" "$PER" "$s"
  mkdir -p "$g/suite"; cp "$g/gen/bin/"* "$g/suite/"; strip "$g/suite/"* || true
  boot_rk "$g/suite" "$g/rk" "$g/serial.log" 10
  crash=$(syz_rk_crash "$g/serial.log")
  last=$(grep -a 'SYZ BEGIN' "$g/serial.log" | tail -1 | awk '{print $3}')
  done_=$(grep -ac 'SYZ END' "$g/serial.log" || true)
  echo "batch $i seeds $s..$((s + PER - 1)): ran=$done_ finished=$(grep -aq 'SYZ DONE' "$g/serial.log" && echo yes || echo no)" | tee -a "$REPORT"
  if [[ -n $crash ]] || ! grep -aq 'SYZ DONE' "$g/serial.log"; then
    fail=1; id=${last#syz}
    echo "  CRASH/HANG in $last: ${crash:-no SYZ DONE (hang or reset)}" | tee -a "$REPORT"
    cp "$g/gen/progs/$id.syz" "$g/gen/c/$id.c" "$OUT/crashes/" 2>/dev/null || true
    cp "$g/serial.log" "$OUT/crashes/$last.log"
  fi
  grep -a -E 'SYZ (END|BEGIN)|^### ' "$g/serial.log" | tr -d '\r' > "$g/trace.txt" || true
done
# Coverage: per syscall, how many generated calls reached the kernel and how
# many returned success (errno=0). Blind mode, so syscall-level only.
python3 - "$RUN/b" >> "$REPORT" <<'PY'
import os, re, sys, collections
root = sys.argv[1]; reached = collections.Counter(); ok = collections.Counter()
for b in sorted(os.listdir(root)):
    names = {}
    pd = os.path.join(root, b, 'gen', 'progs')
    for f in os.listdir(pd):
        calls = [re.match(r'(?:r\d+ = )?([\w$]+)\(', l.strip()) for l in open(os.path.join(pd, f))
                 if l.strip() and not l.startswith('#')]
        names['syz' + f[:-4]] = [m.group(1).split('$')[0] if m else '?' for m in calls]
    cur = None
    for l in open(os.path.join(root, b, 'trace.txt'), errors='replace'):
        m = re.search(r'SYZ BEGIN (\S+)', l)
        if m: cur = names.get(m.group(1), []); continue
        m = re.search(r'### call=(\d+) errno=(\d+)', l)
        if m and cur is not None and int(m.group(1)) < len(cur):
            n = cur[int(m.group(1))]; reached[n] += 1
            if m.group(2) == '0': ok[n] += 1
print('coverage (syscall: reached / succeeded):')
for n in sorted(reached): print(f'  {n:24} {reached[n]:6} {ok[n]:6}')
print(f'coverage summary: {len(reached)} syscalls reached, {sum(1 for n in ok if ok[n])} with >=1 success')
PY
cat "$REPORT"
exit $fail
