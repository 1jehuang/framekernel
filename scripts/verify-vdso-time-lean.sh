#!/usr/bin/env bash
# Rebuild in isolation, compare the exact embedded ELF, then specialize the
# Lean theorem to the bytes at the exported time function's call return site.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root/proofs/lean"
export PATH="$HOME/.elan/bin:$PATH"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
vdso="$root/crates/kernel/vdso"
cp "$vdso"/{build.sh,vdso.S,vdso.lds} "$tmp/"
sh "$tmp/build.sh"
cmp "$tmp/vdso.so" "$vdso/vdso.so"
grep -Fxq 'pub static IMAGE: &[u8] = include_bytes!("../vdso/vdso.so");' "$root/crates/kernel/src/vdso.rs"
cat RkProofs/VdsoTime.lean > "$tmp/Gate.lean"
python3 - "$vdso/vdso.so" >> "$tmp/Gate.lean" <<'PY'
import re, subprocess, sys
elf = sys.argv[1]
rows = subprocess.check_output(['objdump', '-T', elf], text=True).splitlines()
(sym,) = [r.split() for r in rows if r.split()[-1:] == ['__vdso_time']]
assert sym[3] == '.text'
start, size = int(sym[0], 16), int(sym[4], 16)
dump = subprocess.check_output(['objdump', '-d', '-w', '--disassemble=__vdso_time', elf], text=True)
code = bytearray()
for addr, octets in re.findall(r'^\s*([0-9a-f]+):\t([0-9a-f ]+)\t', dump, re.M):
    if int(addr, 16) != start + len(code):
        sys.exit('noncontiguous symbol disassembly')
    code.extend(bytes.fromhex(octets))
if len(code) != size or code[:7] != bytes.fromhex('41 b8 01 00 00 00 e8') or size <= 11:
    sys.exit('unexpected __vdso_time size or mov r8d,1 / call rel32 prefix')
print(f'theorem embeddedTimeContract : VdsoTime.contract {list(code[11:])} := VdsoTime.time_correct')
print('#print axioms embeddedTimeContract')
PY
lean -DwarningAsError=true "$tmp/Gate.lean" > "$tmp/axioms"
python3 - "$tmp/axioms" <<'PY'
from pathlib import Path
import re, sys
report = Path(sys.argv[1]).read_text().strip()
if report != "'embeddedTimeContract' does not depend on any axioms":
    match = re.fullmatch(r"'embeddedTimeContract' depends on axioms: \[([^\]]+)\]", report)
    if not match or set(map(str.strip, match[1].split(','))) - {'propext', 'Classical.choice', 'Quot.sound'}:
        sys.exit(f'unexpected axiom report: {report}')
print(report)
PY
# Change only the extracted bytes in the specialization, not the theorem.
# Evaluate a concrete witness, rather than counting compiler failure as a kill.
python3 - "$tmp/Gate.lean" "$tmp/Mutant.lean" <<'PY'
from pathlib import Path
import sys
src = Path(sys.argv[1]).read_text()
prefix, example = src.rsplit('theorem embeddedTimeContract :', 1)
old = '185, 0, 202, 154, 59'
assert example.count(old) == 1
code = example.split('contract ', 1)[1].split(' :=', 1)[0]
mutant = code.replace(old, '185, 1, 202, 154, 59')
state = '(⟨1000000000, 0, 0, 0, false, none⟩ : VdsoTime.State)'
Path(sys.argv[2]).write_text(prefix +
    f'example : ((VdsoTime.run 8 {code} {state}).map VdsoTime.State.ax) = some 1 := by decide\n' +
    f'example : (VdsoTime.run 8 {mutant} {state}).isNone = true := by decide\n')
PY
lean -DwarningAsError=true "$tmp/Mutant.lean"
echo 'PASS: embedded __vdso_time post-call machine code satisfies Lean contract'
