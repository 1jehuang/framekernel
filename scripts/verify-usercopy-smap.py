#!/usr/bin/env python3
"""Check the linked SMAP window around every direct call to either copy site.

Trust objdump's x86-64 instruction boundaries and nm's symbol addresses.
Assume SMAP_ACTIVE is stable, AC is initially clear, and control enters the
window at its start. Not a proof about asynchronous entry or indirect calls.
"""
import hashlib
from pathlib import Path
import re
import subprocess
import sys


def check(window, start, target, active):
    def disp(address, end):
        return (address - end).to_bytes(4, 'little', signed=True)

    def guard(end):
        return b'\x80\x3d' + disp(active, end) + b'\x00\x74\x03'

    expected = (guard(start + 7) + bytes.fromhex('0f01cb fc e8')
                + disp(target, start + 18) + guard(start + 25) + bytes.fromhex('0f01ca'))
    return window == expected


def main(image):
    names = ('from_user_site', 'to_user_site', 'SMAP_ACTIVE')
    symbols = subprocess.check_output(['nm', '-nC', image], text=True).splitlines()
    values = []
    for name in names:
        sym = 'hal::uaccess::instruction_copy::' + name
        matches = [int(s.split()[0], 16) for s in symbols if s.endswith(' ' + sym)]
        if len(matches) != 1:
            sys.exit('missing or ambiguous: ' + sym)
        values.append(matches[0])
    counts = [0, 0]
    dump = subprocess.check_output(['objdump', '-dw', image], text=True)
    if 'file format elf64-x86-64' not in dump:
        sys.exit('expected x86-64 ELF')
    rows = [(int(a, 16), bytes.fromhex(b)) for a, b in re.findall(
        r'^\s*([0-9a-f]+):\t([0-9a-f ]+)\t', dump, re.M)]
    for i, (addr, insn) in enumerate(rows):
        if len(insn) != 5 or insn[0] != 0xe8:
            continue
        target = addr + 5 + int.from_bytes(insn[1:], 'little', signed=True)
        if target not in values[:2]:
            continue
        start = addr - 13
        seq = rows[max(0, i-4):i+4]
        buf = b''
        for pc, data in seq:
            if pc != start + len(buf):
                sys.exit(f'noncontiguous wrapper at {addr:x}')
            buf += data
        if not check(buf, start, target, values[2]):
            sys.exit(f'invalid SMAP window at {addr:x}')
        for j in range(len(buf)):
            mutated = bytearray(buf)
            mutated[j] ^= 1
            if check(mutated, start, target, values[2]):
                sys.exit(f'accepted altered wrapper byte {j} at {addr:x}')
        counts[values.index(target)] += 1
    if not all(counts):
        sys.exit('missing direct calls for one or both directions')
    print(f'from_user={counts[0]} to_user={counts[1]} sha256={hashlib.sha256(Path(image).read_bytes()).hexdigest()}')


if __name__ == '__main__':
    main(sys.argv[1])
