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
print(f'example : VdsoTime.contract {list(code[11:])} := VdsoTime.time_correct')
PY
lean -DwarningAsError=true "$tmp/Gate.lean"
echo 'PASS: embedded __vdso_time post-call machine code satisfies Lean contract'
