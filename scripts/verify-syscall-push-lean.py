#!/usr/bin/env python3
"""Usage: python3 scripts/verify-syscall-push-lean.py EFI matching.PDB"""
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
entry = runpy.run_path(str(ROOT/'scripts/verify-entry-asm.py'))
lean = ROOT/'proofs/lean'
regs = 'rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15'.split()


def certify(efi, pdb, tmp):
    ins = entry['load_functions'](efi, pdb)['syscall_entry']
    (i,) = [i for i, (_, text) in enumerate(ins) if text.split() == ['mov', 'rsp,QWORD', 'PTR', 'gs:0x0']]
    (j,) = [j for j, (_, text) in enumerate(ins) if text.split() == ['mov', 'rbp,rsp']]
    start, end = ins[i+1][0], ins[j][0]
    headers = subprocess.check_output(['objdump', '-h', efi], text=True)
    (row,) = [l.split() for l in headers.splitlines() if re.match(r'^\s*\d+\s+\.kentry\s', l)]
    size, va, fileoff = (int(row[k], 16) for k in (2, 3, 5))
    if not va <= start < end <= va+size:
        raise ValueError('invalid .kentry span')
    off = fileoff + start-va
    code = list(efi.read_bytes()[off:off+end-start])
    # Refuse attributes or non-u64 fields that would invalidate this repr(C) layout.
    src = entry['SYSCALL_RS']
    layout = re.search(r'#\[repr\(C\)\]\s*(?:#\[(?:derive|cfg_attr)[^\n]*\]\s*)*pub\(crate\) struct SyscallFrame \{([^}]+)\}', src)
    members = re.fullmatch(r'(?:\s*pub\(crate\) \w+: u64,)+\s*', layout[1])
    if not members:
        raise ValueError('unexpected SyscallFrame field type or attributes')
    fields = [regs.index(f) for f in entry['FRAME']]
    witness = tmp/'Witness.lean'
    witness.write_text((lean/'RkProofs/SyscallPush.lean').read_text() + f'''
open SyscallPush
set_option maxRecDepth 4096 in
theorem linked : contract {code} {fields} := by
  intro regs s
  simp [decode, List.foldl, push, List.map, Option.map]
  <;> bv_decide
#print axioms linked
''')
    p = subprocess.run(['lean', '-DwarningAsError=true', witness], cwd=lean,
                       env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"), capture_output=True, text=True)
    return p, off, start, end


if __name__ == '__main__':
    efi, pdb = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        ok, off, start, end = certify(efi, pdb, tmp)
        if ok.returncode or not re.search(r"'linked' depends on axioms: \[(?:propext|Quot.sound|Classical.choice)(?:, (?:propext|Quot.sound|Classical.choice))*\]", ok.stdout):
            sys.exit(ok.stdout + ok.stderr or 'axiom audit missing')
        bad = bytearray(efi.read_bytes())
        if bad[off] != 0x50:
            sys.exit('expected initial PUSH RAX')
        bad[off] = 0x51  # save RCX in the syscall-number slot instead
        mutant = tmp/'mutant.efi'
        mutant.write_bytes(bad)
        fail, *_ = certify(mutant, pdb, tmp)
        if not fail.returncode or 'error:' not in fail.stdout:
            sys.exit('wrong-register PE mutant did not fail its theorem')
        print(f'PASS syscall_entry [{start:#x},{end:#x}): all 15 frame slots, RSP - 120, prior stack suffix; wrong-register image rejected')
