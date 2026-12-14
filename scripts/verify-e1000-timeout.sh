#!/usr/bin/env bash
# Suppress the observed DD bit in an isolated guest, not the IOMMU fault.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
mkdir -p target
d=$(mktemp -d "$PWD/target/e1000-timeout.XXXXXXXX")
echo "e1000 missing DD: $rev in $d"
git archive "$rev" | tar -x -C "$d"
tree=$(git rev-parse "$rev^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$d"
echo "Verified pre-injection source tree: $tree"
cd "$d"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/e1000.rs')
s = p.read_text()
wait = 'if ring::probe_complete(c[12], faults) {'
retain = 'self.quarantined_tx = Some(f);'
if s.count(wait) != 1 or s.count(retain) != 1:
    raise SystemExit('review e1000 timeout injection')
s = s.replace(wait, 'if ring::probe_complete(c[12] & !DESC_DD, faults) {')
p.write_text(s.replace(retain, retain + '''
            assert!(faults > 0);
            assert!(!self.tx_ready());
            assert_eq!(self.transmit(&[0; 64]), Err("e1000 TX quarantined"));
            assert_eq!(self.stale_dma_probe(), Err("e1000 TX quarantined"));
            crate::kprintln!("TX quarantine: retained frame, TX and retry refused after attributed fault");'''))
PY
rc=0
RELEASE=1 IOMMU=1 scripts/run-qemu.sh >boot.log 2>&1 || rc=$?
[[ $rc == 35 ]] || { tail -12 boot.log; exit 1; }
awk '{ sub(/\r$/, "") }
     /^TX quarantine: retained frame, TX and retry refused after attributed fault$/ { seen++ }
     /^\[rust-kernel\] PANIC:/ { panics++; if (seen == 1 && getline && $0 ~ /^e1000 stale probe: missing TX completion or fault \(TX quarantined\)\r?$/) matched++ }
     /P0.6 e1000 stale DMA ok|^\[verdict\]/ { bad++ }
     END { exit !(seen == 1 && panics == 1 && matched == 1 && !bad) }' boot.log
echo 'PASS: e1000 missing DD quarantined TX despite attributed fault'
