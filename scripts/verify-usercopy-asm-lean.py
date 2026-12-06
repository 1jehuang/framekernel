#!/usr/bin/env python3
"""Check both linked usercopy sites against the Lean REP MOVSB memory theorem.
Usage: python3 scripts/verify-usercopy-asm-lean.py UNSTRIPPED_KERNEL_ELF
Trusted: binutils symbol boundaries, disassembly byte columns, and the restricted
instruction interpretation; the theorem is about data memory, not RET/flags.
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
    for site in ('from_user_site', 'to_user_site'):
        sym = 'hal::uaccess::instruction_copy::' + site
        out = subprocess.check_output(['objdump', '-dwC', '--disassemble=' + sym, image], text=True)
        if 'file format elf64-x86-64' not in out or out.count(f'<{sym}>:') != 1:
            sys.exit(f'missing or ambiguous x86-64 symbol: {sym}')
        rows = re.findall(r'^\s*[0-9a-f]+:\t([0-9a-f ]+)\t', out, re.M)
        code = list(bytes.fromhex(' '.join(rows)))
        proof += f'\nexample : UsercopyAsm.decode {code} = some UsercopyAsm.steps := rfl\n'
        for i in range(len(code)):
            mutant = code.copy()
            mutant[i] ^= 1
            proof += f'example : UsercopyAsm.decode {mutant} = none := rfl\n'
    out = subprocess.check_output(['lean', '-DwarningAsError=true', '--stdin'], cwd=LEAN,
                                  env=ENV, input=proof, text=True)
    if "'UsercopyAsm.copyPrefix' depends on axioms: [propext, Classical.choice, Quot.sound]" not in out:
        sys.exit('unexpected axiom audit: ' + out)
    print(out.strip(), '\nBoth linked sites verified:', hashlib.sha256(image.read_bytes()).hexdigest())


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
