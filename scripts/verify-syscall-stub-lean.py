#!/usr/bin/env python3
"""Usage: python3 scripts/verify-syscall-stub-lean.py EFI matching.PDB

Lean certificate for the whole linked `syscall_entry` stub
(`proofs/lean/RkProofs/SyscallStub.lean`):
  * entryContract: swapgs .. call (GS swap, user RSP park, KPTI CR3 switch,
    SyscallFrame layout, RBP/RDI frame pointer, 16-byte alignment, DF=0)
  * exitContract: after call .. sysretq (every GPR restored from its named
    slot, RAX = dispatch result, RSP = gs:[8], user CR3, GS swapped back)
  * iretContract: `iret_resume(img, e)` (cli, copy of the PreemptFrame into
    e.exit by `rep movsq`, user CR3, all 15 GPR pops, iretq frame = img's)
  * trapEntry/Mid/ExitContract: `isr_lapic_timer` Ring 3 path (KPTI kernel
    CR3, SMAP clac, frame save, the two Rust calls, frame restore, KPTI user
    CR3 iff the frame's CS is Ring 3, iretq)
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
    iret = entry['load_functions'](efi, pdb)['iret_resume']
    if iret[-1][1].split() != ['iretq']:
        raise ValueError('iret_resume must end in iretq')
    istart, iend = iret[0][0], iret[-1][0] + 2
    if not va <= istart < iend <= va+size:
        raise ValueError('invalid iret_resume span')
    tim = entry['load_functions'](efi, pdb)['isr_lapic_timer']
    calls = [k for k, (_, t) in enumerate(tim) if t.split()[0] == 'call']
    (ir,) = [k for k, (_, t) in enumerate(tim) if t.split() == ['iretq']][:1]
    timer = (tim[0][0], tim[calls[0]+1][0], tim[calls[1]+1][0], tim[ir][0] + 2)
    global TIMER, PF
    TIMER = timer
    pf = entry['load_functions'](efi, pdb)['isr_page_fault']
    pc = [k for k, (_, t) in enumerate(pf) if t.split()[0] == 'call']
    (pr,) = [k for k, (_, t) in enumerate(pf) if t.split() == ['iretq']][:1]
    PF = (pf[0][0], pf[pc[0]+1][0], pf[pr][0] + 2)
    return fileoff - va, start, mid, end, istart, iend


def certify(efi, pdb, tmp):
    base, start, mid, end, istart, iend = locate(efi, pdb)
    data = efi.read_bytes()
    pre = list(data[base+start:base+mid])
    post = list(data[base+mid:base+end])
    iret = list(data[base+istart:base+iend])
    alts = '|'.join(['⟨rfl, -⟩'] * 20)
    alts15 = '|'.join(['⟨rfl, -⟩'] * 15)
    t0, t1, t2, t3 = TIMER
    tent, tmid, texit = (list(data[base+a:base+b]) for a, b in ((t0, t1), (t1, t2), (t2, t3)))
    p0, p1, p2 = PF
    pent, pexit = list(data[base+p0:base+p1]), list(data[base+p1:base+p2])
    alts16 = '|'.join(['⟨rfl, -⟩'] * 16)
    N = ("sub_eq_self, BitVec.add_assoc, sub_sub', sub_add_le, sub_add_ge, add_sub_le, add_sub_ge, "
         "sub_eq_sub, sub_eq_add, add_eq_sub")
    fields = [regs.index(f) for f in entry['FRAME']]
    simp = 'simp [runP, runP.jumpTo, exec, St.read, readLog, Regs.get, Regs.set, Regs.ofFn, rsp, setRsp, h, frameLog, ' \
           'BitVec.add_assoc, sub_sub\', sub_add\', disp32, slotOf, List.zipIdx] <;> split <;> simp_all'
    witness = tmp/'Witness.lean'
    witness.write_text((lean/'RkProofs/SyscallStub.lean').read_text() + f'''
open SyscallStub
set_option linter.unusedSimpArgs false
set_option maxRecDepth 8192 in
theorem linked_entry : entryContract {pre} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g ugs kgs cr3 zf df ifl ac glob fx fxc mem
  by_cases h : mem (kgs + 48) = 0 <;> {simp}
set_option maxRecDepth 8192 in
theorem linked_exit : exitContract {post} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g kgs ugs cr3 zf df ifl ac glob fx fxc mem
  by_cases h : mem (kgs + 56) = 0 <;> {simp}
set_option maxRecDepth 16384 in
theorem linked_iret : iretContract {iret} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g gs kgs cr3 zf df ifl ac glob fx fxc mem img e h1 h2 h3
  simp only [img, e] at *
  simp only [runP, runP.jumpTo, exec, disp32, Regs.get, Regs.set, Nat.reduceAdd, Nat.reduceMul, Nat.reduceDiv,
    Nat.reduceMod, Nat.reduceSub, Nat.reducePow, BitVec.toNat_ofNat, Bool.false_eq_true, ite_false]
  simp (disch := simp only [Disj, Regs.get, BitVec.toNat_add, BitVec.toNat_ofNat]; omega) only [movsq_bulk]
  simp only [bulk, bulkLog, St.read, readLog, Regs.get, Regs.set, BitVec.add_assoc, Nat.reduceAdd,
    Nat.reduceMul, BitVec.reduceAdd, BitVec.ofNat_eq_ofNat]
  simp [runP, runP.jumpTo, exec, readLog, St.read, Regs.get, Regs.set, rsp, setRsp, BitVec.add_assoc]
  all_goals split <;> simp_all [readLog]
  all_goals intro a b hab
  all_goals rcases hab with {alts}
  all_goals (simp only [BitVec.toNat_add, BitVec.toNat_ofNat]; omega)
set_option maxRecDepth 16384 in
theorem timer_entry : trapEntryContract {tent} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g gs kgs cr3 zf df ifl ac glob fx fxc mem T kcr3 hcs h1 h2
  simp only [T, kcr3] at *
  simp only [Nat.reduceAdd, Nat.reduceDiv, Nat.reduceMod, Nat.reduceSub, Nat.reduceMul, disp32]
  have hcs' : ¬ (mem (g.r4 + 8#64) &&& 3#64 = 0#64) := hcs
  simp [runP, runP.jumpTo, exec, St.read, readLog, Regs.get, Regs.set, rsp, setRsp, hcs', {N}]
  all_goals (split <;> split <;> simp_all [readLog, {N}])
  all_goals intro a b hab
  all_goals rcases hab with {alts15}
  all_goals bv_omega
theorem timer_mid : trapMidContract {tmid} := by
  refine ⟨_, rfl, ?_⟩
  intro s; simp [runP, exec]
set_option maxRecDepth 16384 in
theorem timer_exit : trapExitContract {texit} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g gs kgs cr3 zf df ifl ac glob fx fxc mem f T h1
  simp only [f, T] at *
  simp only [Nat.reduceAdd, Nat.reduceDiv, Nat.reduceMod, Nat.reduceSub, Nat.reduceMul, disp32]
  simp [runP, runP.jumpTo, exec, St.read, readLog, Regs.get, Regs.set, rsp, setRsp, {N}]
  split
  · simp_all [readLog, {N}]
  · split <;> simp_all [readLog, {N}]
set_option maxRecDepth 16384 in
theorem pf_entry : userTrapEntryContract {pent} {fields} 14 := by
  refine ⟨_, rfl, ?_⟩
  intro g gs kgs cr3 zf df ifl ac glob fx fxc mem T kcr3 f hcs h1 h2
  simp only [T, kcr3, f] at *
  simp only [Nat.reduceAdd, Nat.reduceDiv, Nat.reduceMod, Nat.reduceSub, Nat.reduceMul, disp32]
  have hcs' : ¬ (mem (g.r4 + 16#64) &&& 3#64 = 0#64) := hcs
  simp [runP, runP.jumpTo, exec, St.read, readLog, Regs.get, Regs.set, rsp, setRsp, hcs', {N}]
  all_goals (split <;> split <;> simp_all [readLog, {N}])
  all_goals refine ⟨⟨_, rfl⟩, ?_⟩
  all_goals intro a b hab
  all_goals rcases hab with {alts16}
  all_goals bv_omega
set_option maxRecDepth 16384 in
theorem pf_exit : userTrapExitContract {pexit} {fields} := by
  refine ⟨_, rfl, ?_⟩
  intro g gs kgs cr3 zf df ifl ac glob fx L fxc mem f T h1
  simp only [f, T] at *
  simp only [Nat.reduceAdd, Nat.reduceDiv, Nat.reduceMod, Nat.reduceSub, Nat.reduceMul, disp32]
  simp [runP, runP.jumpTo, exec, St.read, readLog, Regs.get, Regs.set, rsp, setRsp, {N}]
  all_goals (split <;> (try split) <;> (try split) <;> simp_all [readLog, {N}])
#print axioms pf_entry
#print axioms pf_exit
#print axioms linked_entry
#print axioms linked_exit
#print axioms linked_iret
#print axioms timer_entry
#print axioms timer_mid
#print axioms timer_exit
''')
    p = subprocess.run(['lean', '-DwarningAsError=true', witness], cwd=lean,
                       env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"),
                       capture_output=True, text=True)
    ok = p.returncode == 0 and all(re.search(f"'{n}' {AXIOMS}", p.stdout) for n in ('linked_entry', 'linked_exit', 'linked_iret', 'timer_entry', 'timer_mid', 'timer_exit', 'pf_entry', 'pf_exit'))
    return ok, p, base, start, mid, end, istart, iend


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
        ok, p, base, start, mid, end, istart, iend = certify(efi, pdb, tmp)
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
            'iret_resume: no cli (cld)': [(base + istart, 0xfa, 0xfc)],
            'iret_resume: copy 19 words': [(data.index(bytes([0xb9, 0x14, 0, 0, 0]), base + istart) + 1, 0x14, 0x13)],
            'iret_resume: pop rbx for rax': [(base + iend - 3, 0x58, 0x5b)],
            'timer: kernel CR3 from user slot': [(base + TIMER[0] + 12, 0x30, 0x38)],
            'timer: pop r14 for r15': [(base + TIMER[2] + 4, 0x5f, 0x5e)],
            'timer: user CR3 from kernel slot': [(base + TIMER[3] - 12, 0x38, 0x30)],
            '#PF: kernel CR3 from user slot': [(base + PF[0] + 12, 0x38, 0x40)],
            '#PF: vector 13': [(data.index(bytes([0xbe, 0x0e, 0, 0, 0]), base + PF[0]) + 1, 0x0e, 0x0d)],
            '#PF: exit FXSAVE instead of FXRSTOR': [(data.index(bytes([0x48, 0x0f, 0xae, 0x0c, 0x24]), base + PF[1]) + 3, 0x0c, 0x04)],
        }
        for name, edits in controls.items():
            bad, *_ = certify(mutate(efi, tmp, edits), pdb, tmp)
            if bad:
                sys.exit(f'mutant not rejected: {name}')
        print(f'PASS syscall_entry [{start:#x},{mid:#x}) entry, [{mid:#x},{end:#x}) sysret exit, '
              f'iret_resume [{istart:#x},{iend:#x}), isr_lapic_timer [{TIMER[0]:#x},{TIMER[3]:#x}), '
              f'isr_page_fault user path [{PF[0]:#x},{PF[2]:#x}); '
              f'{len(controls)} byte mutants rejected')
