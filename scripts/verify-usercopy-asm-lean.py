#!/usr/bin/env python3
"""Check both linked usercopy sites against the Lean REP MOVSB memory theorem.
Usage: python3 scripts/verify-usercopy-asm-lean.py UNSTRIPPED_KERNEL_ELF
Trusted: binutils symbol boundaries, disassembly byte columns, and the restricted
instruction interpretation. REP data memory and the two possible return
epilogues are checked separately. RFLAGS and exception dispatch are not proved.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
LEAN = ROOT / 'proofs/lean'
ENV = dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}")


def main(image):
    proof = (LEAN / 'RkProofs/UsercopyAsm.lean').read_text()
    symbols = subprocess.check_output(['nm', '-SC', image], text=True).splitlines()
    bodies = set()
    for site in ('from_user_site', 'to_user_site', 'return_efault'):
        sym = 'hal::uaccess::instruction_copy::' + site
        out = subprocess.check_output(['objdump', '-dwC', '--disassemble=' + sym, image], text=True)
        if 'file format elf64-x86-64' not in out or out.count(f'<{sym}>:') != 1:
            sys.exit(f'missing or ambiguous x86-64 symbol: {sym}')
        entries = [line.split() for line in symbols if line.endswith(' ' + sym)]
        if len(entries) != 1 or entries[0][2].lower() != 't':
            sys.exit(f'expected one text symbol: {sym}')
        start, size = (int(x, 16) for x in entries[0][:2])
        data = bytearray()
        for addr, row in re.findall(r'^\s*([0-9a-f]+):\t([0-9a-f ]+)\t', out, re.M):
            if int(addr, 16) != start + len(data):
                sys.exit(f'noncontiguous disassembly: {sym}')
            data.extend(bytes.fromhex(row))
        if len(data) != size:
            sys.exit(f'incomplete symbol bytes: {sym}')
        body = bytes(data)
        if not body or body in bodies:
            sys.exit(f'empty or folded directional copy site: {sym}')
        bodies.add(body)
        code = list(body)
        if site == 'return_efault':
            def contract(raw, pc='pc', rest='rest'):
                return (f'UsercopyAsm.faultReturn {raw} ({pc} :: {rest}) = '
                        f'some ((-14 : UInt64), {pc}, {rest})')
            binders = '(pc : UInt64) (rest : List UInt64)'
            proof += f'\nexample {binders} : {contract(code)} := rfl\n'
            for i in range(len(code)):
                mutant = code.copy()
                mutant[i] ^= 1
                proof += f'example : ¬ ({contract(mutant, "0", "[]")}) := by decide\n'
            continue
        proof += f'\nexample : UsercopyAsm.decode {code} = some UsercopyAsm.steps := rfl\n'
        proof += (f'example (m : UsercopyAsm.Mem) (s d k r : Nat) : '
                  f'∀ op ∈ (UsercopyAsm.decode {code}).toList, '
                  'op (op m s d k) (s+k) (d+k) r = op m s d (k+r) := by '
                  'simp [UsercopyAsm.decode, UsercopyAsm.restart]\n')
        def success(raw, ax='ax', pc='pc', rest='rest'):
            return (f'UsercopyAsm.successReturn {raw} {ax} ({pc} :: {rest}) = '
                    f'some (0, {pc}, {rest})')
        proof += (f'example (ax pc : UInt64) (rest : List UInt64) : {success(code)} '
                  ':= by simp [UsercopyAsm.successReturn]\n')
        for i in range(len(code)):
            mutant = code.copy()
            mutant[i] ^= 1
            proof += f'example : UsercopyAsm.decode {mutant} = none := rfl\n'
            proof += f'example : ¬ ({success(mutant, "42", "123", "[]")}) := by decide\n'
    check = subprocess.run(['lean', '-DwarningAsError=true', '--stdin'], cwd=LEAN,
                           env=ENV, input=proof, text=True, stdout=subprocess.PIPE)
    out = check.stdout
    if check.returncode:
        sys.exit(out or 'Lean failed without diagnostics')
    if "'UsercopyAsm.copyPrefix' depends on axioms: [propext, Classical.choice, Quot.sound]" not in out:
        sys.exit('unexpected axiom audit: ' + out)
    print(out.strip(), '\nBoth linked copy sites and EFAULT continuation verified:', hashlib.sha256(image.read_bytes()).hexdigest())


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
