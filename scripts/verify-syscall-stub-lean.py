#!/usr/bin/env python3
"""Usage: python3 scripts/verify-syscall-stub-lean.py EFI matching.PDB

Lean certificate for the whole linked `syscall_entry` stub
(`proofs/lean/RkProofs/SyscallStub.lean`):
  * entryContract: swapgs .. call (GS swap, user RSP park, KPTI CR3 switch,
    SyscallFrame layout, RBP/RDI frame pointer, 16-byte alignment, DF=0)
  * exitContract: after call .. sysretq (every GPR restored from its named
    slot, RAX = dispatch result, RSP = gs:[8], user CR3, GS swapped back)
Mutation controls on the real image bytes must each break a theorem.
"""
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
AXIOMS = r"depends on axioms: \[(?:propext|Quot.sound|Classical.choice)(?:, (?:propext|Quot.sound|Classical.choice))*\]"


def locate(efi, pdb):
    ins = entry['load_functions'](efi, pdb)['syscall_entry']
    (c,) = [k for k, (_, t) in enumerate(ins) if t.split()[0] == 'call']
    if ins[0][1].split() != ['swapgs'] or ins[-1][1].split() != ['sysretq']:
        raise ValueError('syscall_entry must run swapgs .. sysretq')
    start, mid, end = ins[0][0], ins[c+1][0], ins[-1][0] + 3
    headers = subprocess.check_output(['objdump', '-h', efi], text=True)
    (row,) = [l.split() for l in headers.splitlines() if re.match(r'^\s*\d+\s+\.kentry\s', l)]
    size, va, fileoff = (int(row[k], 16) for k in (2, 3, 5))
    if not va <= start < mid < end <= va+size:
        raise ValueError('invalid .kentry span')
    return fileoff - va, start, mid, end


def certify(efi, pdb, tmp):
    base, start, mid, end = locate(efi, pdb)
    data = efi.read_bytes()
    pre = list(data[base+start:base+mid])
    post = list(data[base+mid:base+end])
    fields = [regs.index(f) for f in entry['FRAME']]
    simp = 'simp [runP, exec, St.read, Regs.get, Regs.set, Regs.ofFn, rsp, setRsp, h, frameLog, ' \
           'BitVec.add_assoc, sub_sub\', sub_add\', disp32, slotOf, List.zipIdx] <;> split <;> simp_all'
    witness = tmp/'Witness.lean'
    witness.write_text((lean/'RkProofs/SyscallStub.lean').read_text() + f'''
open SyscallStub
set_option linter.unusedSimpArgs false
set_option maxRecDepth 8192 in
theorem linked_entry : entryContract {pre} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g ugs kgs cr3 zf df mem
  by_cases h : mem (kgs + 48) = 0 <;> {simp}
set_option maxRecDepth 8192 in
theorem linked_exit : exitContract {post} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g kgs ugs cr3 zf df mem
  by_cases h : mem (kgs + 56) = 0 <;> {simp}
#print axioms linked_entry
#print axioms linked_exit
''')
    p = subprocess.run(['lean', '-DwarningAsError=true', witness], cwd=lean,
                       env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"),
                       capture_output=True, text=True)
    ok = p.returncode == 0 and all(re.search(f"'{n}' {AXIOMS}", p.stdout) for n in ('linked_entry', 'linked_exit'))
    return ok, p, base, start, mid, end


def mutate(efi, tmp, edits):
    bad = bytearray(efi.read_bytes())
    for off, old, new in edits:
        if bad[off] != old:
            sys.exit(f'mutation anchor {off:#x}: expected {old:#x}, found {bad[off]:#x}')
        bad[off] = new
    out = tmp/'mutant.efi'
    out.write_bytes(bad)
    return out


if __name__ == '__main__':
    src_efi, src_pdb = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        # Snapshot the pair: a concurrent cargo build must not swap bytes mid-run.
        efi, pdb = tmp/'image.efi', tmp/'image.pdb'
        efi.write_bytes(src_efi.read_bytes())
        pdb.write_bytes(src_pdb.read_bytes())
        ok, p, base, start, mid, end = certify(efi, pdb, tmp)
        if not ok:
            sys.exit(p.stdout + p.stderr or 'axiom audit missing')
        data = efi.read_bytes()
        pop_r15 = base + mid + 3        # 41 5f after `mov rsp, rbp`
        pop_rbp = pop_r15 + 8           # 5d
        swapgs_out = base + end - 6     # 0f 01 f8 before sysretq
        jz_in = data.index(bytes([0x74, 0x03]), base + start) + 1
        controls = {
            'restore rbx into rbp slot': [(pop_rbp, 0x5d, 0x5b)],
            'restore r14 for r15': [(pop_r15 + 1, 0x5f, 0x5e)],
            'skip KPTI CR3 on entry (jz +0)': [(jz_in, 0x03, 0x00)],
            'drop exit swapgs (nop)': [(swapgs_out + 2, 0xf8, 0xf9)],
        }
        for name, edits in controls.items():
            bad, *_ = certify(mutate(efi, tmp, edits), pdb, tmp)
            if bad:
                sys.exit(f'mutant not rejected: {name}')
        print(f'PASS syscall_entry [{start:#x},{mid:#x}) entry and [{mid:#x},{end:#x}) sysret exit; '
              f'{len(controls)} byte mutants rejected')
