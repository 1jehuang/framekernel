#!/usr/bin/env python3
"""Check the three usercopy entry instruction sequences in a linked x64 EFI/PDB pair.
Only the bytes through RET are certified, not fault routing or the calls to these sites.
Usage: python3 scripts/verify-efi-usercopy.py EFI PDB
"""
import os
from pathlib import Path
import re
import subprocess
import sys


def output(*args):
    return subprocess.check_output(args, text=True)


def unique(pattern, text):
    (match,) = re.findall(pattern, text, re.M)
    return match


def main(efi, pdb):
    info = output('llvm-readobj', '--coff-debug-directory', efi)
    summary = output('llvm-pdbutil', 'dump', '-summary', pdb)
    for k, pat in [('GUID', r'(\{[0-9A-Fa-f-]+\})'), ('Age', r'(\d+)')]:
        if unique('PDB' + k + ': ' + pat, info) != unique(r'^\s*' + k + ': ' + pat, summary):
            sys.exit('EFI and PDB do not match: ' + k)
    hdr = output('objdump', '-h', efi)
    if 'file format pei-x86-64' not in hdr:
        sys.exit('not an x86-64 PE')
    section, size, offset = unique(r'^\s*(\d+)\s+\.text\s+([\da-f]+)\s+[\da-f]+\s+[\da-f]+\s+([\da-f]+)', hdr)
    image = efi.read_bytes()
    symbols = output('llvm-pdbutil', 'dump', '-publics', pdb)
    root = Path(__file__).resolve().parents[1] / 'proofs/lean'
    proof = (root/'RkProofs/UsercopyAsm.lean').read_text()
    for name, length in [('to_user_site', 8), ('from_user_site', 5), ('return_efault', 8)]:
        seg, addr = unique(r'`_R\w*3hal7uaccess16instruction_copy' + str(len(name)) + name + r'`\s*\n\s*flags = function, addr = (\d+):(\d+)', symbols)
        addr = int(addr)
        if int(seg) != int(section) + 1 or addr + length > int(size, 16):
            sys.exit('symbol outside .text: ' + name)
        off = int(offset, 16) + addr
        code = list(image[off:off+length])
        if name == 'return_efault':
            proof += f'\nexample (pc : UInt64) (rest : List UInt64) : UsercopyAsm.faultReturn {code} (pc :: rest) = some ((-14 : UInt64), pc, rest) := rfl\n'
        else:
            proof += f'\nexample : UsercopyAsm.decode {code} = some UsercopyAsm.steps := rfl\n'
    subprocess.run(['lean', '-DwarningAsError=true', '--stdin'], input=proof, text=True, check=True,
                   cwd=root, env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"))
    print('PASS: both EFI copy sites and EFAULT continuation')


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
