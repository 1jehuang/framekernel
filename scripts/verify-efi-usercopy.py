#!/usr/bin/env python3
"""Check the three usercopy entry instruction sequences in a linked x64 EFI/PDB pair.
Lean checks the site bytes through RET. A separate structural check covers
direct CALLs in disassembled executable sections, not indirect control flow,
traps or flag stability.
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


def window_flag(text, call):
    """Decode RIP-relative CMP/JE around STAC; CLD; CALL and matching CLAC."""
    start = call - 13
    w = text[start:call+17]
    if (start < 0 or len(w) != 30 or w[:2] != b'\x80\x3d'
            or w[6:14] != bytes.fromhex('00 74 03 0f 01 cb fc e8')
            or w[18:20] != b'\x80\x3d' or w[24:] != bytes.fromhex('00 74 03 0f 01 ca')):
        raise ValueError(f'invalid direct-copy SMAP window at .text+{call:#x}')
    pre = start + 7 + int.from_bytes(w[2:6], 'little', signed=True)
    post = start + 25 + int.from_bytes(w[20:24], 'little', signed=True)
    if pre != post:
        raise ValueError('entry and exit consult different SMAP flags')
    return pre


def require_matching_pdb(efi, pdb):
    info = output('llvm-readobj', '--coff-debug-directory', efi)
    summary = output('llvm-pdbutil', 'dump', '-summary', pdb)
    check_debug_identity(info, summary)


def check_debug_identity(info, summary):
    for k, pat in [('GUID', r'(\{[0-9A-Fa-f-]+\})'), ('Age', r'(\d+)')]:
        if unique('PDB' + k + ': ' + pat, info) != unique(r'^\s*' + k + ': ' + pat, summary):
            sys.exit('EFI and PDB do not match: ' + k)


def main(efi, pdb):
    require_matching_pdb(efi, pdb)
    hdr = output('objdump', '-h', efi)
    if 'file format pei-x86-64' not in hdr:
        sys.exit('not an x86-64 PE')
    section, size, vma, offset = unique(r'^\s*(\d+)\s+\.text\s+([\da-f]+)\s+([\da-f]+)\s+[\da-f]+\s+([\da-f]+)', hdr)
    image = efi.read_bytes()
    symbols = output('llvm-pdbutil', 'dump', '-publics', pdb)
    root = Path(__file__).resolve().parents[1] / 'proofs/lean'
    proof = (root/'RkProofs/UsercopyAsm.lean').read_text()
    copy_targets = set()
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
            copy_targets.add(int(vma, 16) + addr)
            proof += f'\nexample : UsercopyAsm.decode {code} = some UsercopyAsm.steps := rfl\n'
            proof += (f'example (ax pc : UInt64) (rest : List UInt64) : UsercopyAsm.successReturn {code} ax (pc :: rest) = '
                      'some (0, pc, rest) := by simp [UsercopyAsm.successReturn]\n')
    text = image[int(offset, 16):int(offset, 16)+int(size, 16)]
    # Do not silently omit a new caller in an entry or trampoline section.
    # Only .text windows have been decoded, so reject outside callers.
    dis = output('objdump', '-wd', '-M', 'intel', efi)
    flags, seen, count = set(), set(), 0
    for pc, dest in re.findall(r'^\s*([\da-f]+):\s+e8(?: [\da-f]{2}){4}\s+call\s+0x([\da-f]+)\b', dis, re.M):
        target = int(dest, 16)
        if target in copy_targets:
            call = int(pc, 16) - int(vma, 16)
            if not 0 <= call < len(text):
                sys.exit(f'direct copy caller outside .text: {pc}')
            flags.add(window_flag(text, call))
            seen.add(target)
            count += 1
    if seen != copy_targets or len(flags) != 1:
        sys.exit('missing direct copy call or inconsistent runtime SMAP flag')
    subprocess.run(['lean', '-DwarningAsError=true', '--stdin'], input=proof, text=True, check=True,
                   cwd=root, env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"))
    print(f'PASS: both EFI copy sites and EFAULT continuation; {count} direct call windows checked')
    return int(vma, 16) + flags.pop()


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
