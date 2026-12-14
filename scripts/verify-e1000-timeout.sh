#!/usr/bin/env bash
# Suppress exactly one observed input to the completion predicate.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
missing=${2:-DD}
case "$missing" in DD|fault) ;; *) echo 'expected DD or fault' >&2; exit 2 ;; esac
mkdir -p target
d=$(mktemp -d "$PWD/target/e1000-timeout.XXXXXXXX")
echo "e1000 missing $missing: $rev in $d"
git archive "$rev" | tar -x -C "$d"
tree=$(git rev-parse "$rev^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$d"
echo "Verified pre-injection source tree: $tree"
cd "$d"
python3 - "$missing" <<'PY'
import sys
from pathlib import Path
p = Path('crates/hal/src/e1000.rs')
s = p.read_text()
wait = 'if ring::probe_complete(c[12], faults) {'
retain = 'self.quarantined_tx = Some(f);'
start = 'let mut completed = false;'
if any(s.count(anchor) != 1 for anchor in (start, wait, retain)):
    raise SystemExit('review e1000 timeout injection')
args = {'DD': 'c[12] & !DESC_DD, faults', 'fault': 'c[12], 0'}[sys.argv[1]]
s = s.replace(start, start + '\n        let mut saw_dd = false;')
s = s.replace(wait, 'saw_dd |= c[12] & DESC_DD != 0;\n            if ring::probe_complete(' + args + ') {')
p.write_text(s.replace(retain, '''let probe_addr = f.addr();
            self.quarantined_tx = Some(f);
            assert!(was && refused && saw_dd && faults > 0);
            assert!(!self.tx_ready());
            assert_eq!(self.transmit(&[0; 64]), Err("e1000 TX quarantined"));
            assert_eq!(self.stale_dma_probe(), Err("e1000 TX quarantined"));
            assert_eq!(self.quarantined_tx.as_ref().unwrap().addr(), probe_addr);
            crate::kprintln!("TX quarantine: retained original frame, TX and retry refused, masked @INPUT@");'''.replace('@INPUT@', sys.argv[1])))
PY
rc=0
RELEASE=1 IOMMU=1 scripts/run-qemu.sh >boot.log 2>&1 || rc=$?
[[ $rc == 35 ]] || { tail -12 boot.log; exit 1; }
awk -v missing="$missing" '{ sub(/\r$/, "") }
     /^TX quarantine:/ { if ($0 == "TX quarantine: retained original frame, TX and retry refused, masked " missing) seen++; else bad++ }
     /^\[rust-kernel\] PANIC:/ { panics++; if (seen == 1 && getline && $0 ~ /^e1000 stale probe: missing TX completion or fault \(TX quarantined\)\r?$/) matched++ }
     /P0.6 e1000 stale DMA ok|^\[verdict\]/ { bad++ }
     END { exit !(seen == 1 && panics == 1 && matched == 1 && !bad) }' boot.log
echo "PASS: e1000 missing $missing quarantined TX and retained the original frame"
