#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
import subprocess

rust = Path('../../crates/hal/src/nvme.rs').read_text()
# Pin the complete bitmap declaration, acquire and Drop, plus the token surface.
start = rust.index('    static CLAIMED:')
end = rust.index('\n\n    pub struct NvmeController', start)
operations = Path('../../crates/hal/src/nvme_claim.rs').read_bytes()
if sha256(rust[start:end+1].encode() + operations).hexdigest() != '228a3114668fe3dee12a1a47bdbcbb19e141c045ace14f9efe287bba817a29e6':
    raise SystemExit('review ControllerClaim projection: bitmap or RMW changed')
retirement = rust[rust.index('    fn release_frame('):rust.index('    impl NvmeController {')]
if sha256(retirement.encode()).hexdigest() != '8bb17620d45444df540d9ab476c03333beacb1788f9d58f67f225b28a2baf188':
    raise SystemExit('review NVMe per-page release and sticky Drop result')
for text, count in [('CLAIMED', 3), ('ControllerClaim', 5),
                    ('claim: Option<ControllerClaim>', 1),
                    ('let claim = ControllerClaim::acquire(dev)?;', 1),
                    ('claim: Some(claim)', 1), ('.claim', 7),
                    ('core::mem::forget(self.claim.take());', 4),
                    ('core::mem::forget(me.claim.take());', 2)]:
    if rust.count(text) != count:
        raise SystemExit('review NVMe token lifecycle: ' + text)

path = Path('RkProofs/NvmeClaim.lean')
lean = path.read_text()
subprocess.run(['lean', '-DwarningAsError=true', path], check=True)
for old, new, diagnostic in [
    ('ok && page) true', 'page) true', 'unsolved goals'),
    ('<<< 3', '<<< 2', 'counterexample'),
    ('if c.bit then 0', 'if c.bit then 1', 'unsolved goals'),
    ('lost := true', 'bit := false', 'rfl')]:
    if lean.count(old) != 1:
        raise SystemExit('missing mutation anchor: ' + old)
    run = subprocess.run(['lean', '--stdin'], input=lean.replace(old, new),
                         capture_output=True, text=True)
    if run.returncode != 1 or diagnostic not in run.stdout:
        raise SystemExit(f'unexpected result for {new}: {run.stdout}{run.stderr}')
    print(f'NVMe claim: rejected {old} -> {new}')
PY

model=RkProofs/NvmeEnable.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/\.fatal :: _ => some .fatal/.fatal :: _ => some .ready/' "$model" | lean --stdin 2>&1); then
    echo 'NVMe fatal status accepted' >&2
    exit 1
fi
grep -q 'case succ.cons.fatal' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'NVMe enable: rejected fatal-as-ready'

model=RkProofs/NvmeDisable.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/\.fatal :: _ => some .fatal/.fatal :: _ => some .disabled/' "$model" | lean --stdin 2>&1); then
    echo 'NVMe fatal status accepted as disabled' >&2
    exit 1
fi
grep -q 'case succ.cons.fatal' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'NVMe disable: rejected fatal-as-disabled'
for rewrite in 's/ok \&\& complete/complete/' 's/else addr :: pins/else pins/'; do
    if out=$(sed "$rewrite" "$model" | lean --stdin 2>&1); then
        echo "NVMe retirement mutation survived: $rewrite" >&2
        exit 1
    fi
    grep -q 'case cons.false' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "NVMe retirement: rejected $rewrite"
done
if out=$(sed 's/(false, xs.map Prod.fst)/(false, [])/' "$model" | lean --stdin 2>&1); then
    echo 'NVMe lost reset discarded retained addresses' >&2
    exit 1
fi
for branch in none some.pending some.fatal; do
    grep -Fxq "case $branch" <<<"$out" || { echo "$out" >&2; exit 1; }
done
echo 'NVMe retirement: rejected forgetting frames without disable acknowledgement'

# Build both prerequisites from the checked files, not stale Lake objects.
objects=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/nvme-lean.XXXXXXXX")
trap 'rm -rf "$objects"' EXIT
mkdir "$objects/RkProofs"
export LEAN_PATH="$objects"
for unit in NvmeClaim NvmeDisable NvmeRetirement; do
    lean -DwarningAsError=true -o "$objects/RkProofs/$unit.olean" "RkProofs/$unit.lean"
done
printf 'import RkProofs.NvmeRetirement\n#print axioms RkProofs.NvmeRetirement.quarantine\n' |
    lean --stdin | grep -Fx "'RkProofs.NvmeRetirement.quarantine' depends on axioms: [propext, Classical.choice, Quot.sound]"
for rewrite in 's/(decide (poll n samples = some .disabled))/true/' \
               's/disabled)) (xs.map Prod.snd)/disabled)) (xs.tail.map Prod.snd)/'; do
    if out=$(sed "$rewrite" RkProofs/NvmeRetirement.lean | lean --stdin 2>&1); then
        echo "NVMe claim adapter mutation survived: $rewrite" >&2
        exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "NVMe claim adapter: rejected $rewrite"
done

# Decoded event histories: nonmatching records never increase the count.
audit=$( { cat RkProofs/ProbeFault.lean; printf '\n#print axioms ProbeFault.vtd_insert_nonmatch\n#print axioms ProbeFault.amd_insert_nonmatch\n'; } | lean -DwarningAsError=true --stdin )
grep -Fx "'ProbeFault.vtd_insert_nonmatch' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'ProbeFault.amd_insert_nonmatch' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for rewrite in 's/f.bdf == target/f.bdf != target/' 's/f.bdf == q.bdf/f.bdf != q.bdf/'; do
    if out=$(sed "$rewrite" RkProofs/ProbeFault.lean | lean --stdin 2>&1); then
        echo "fault attribution mutation survived: $rewrite" >&2
        exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "fault attribution: rejected $rewrite"
done

# Relative dword geometry only. The production adapter is pinned in verify-nvme-drop.py.
fields=(active_fields unused_fields write_inside aligned fields_disjoint unused_misses_routes)
audit=$( { cat RkProofs/MsixLayout.lean; printf '\n#print axioms MsixLayout.%s\n' "${fields[@]}"; } | lean -DwarningAsError=true --stdin )
for field in "${fields[@]}"; do
    axioms='propext, Quot.sound'
    case $field in
        unused_fields) axioms=propext ;;
        write_inside) axioms='propext, Classical.choice, Quot.sound' ;;
    esac
    grep -Fx "'MsixLayout.$field' depends on axioms: [$axioms]" <<<"$audit"
done
if out=$(sed 's/:= 16 \* v +/:= 12 * v +/' RkProofs/MsixLayout.lean | lean --stdin 2>&1); then
    echo 'MSI-X stride mutation survived' >&2
    exit 1
fi
grep -q 'error: omega could not prove the goal' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'MSI-X layout rejected overlapping vector stride'
