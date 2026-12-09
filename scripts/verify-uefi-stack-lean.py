#!/usr/bin/env python3
"""Bind the Lean BSP handoff theorem to the release PE's actual .text bytes.
Usage: verify-uefi-stack-lean.py path/to/boot-uefi.efi
The existing objdump CFG/PE checker identifies the unique straight-line site;
we also decode its preceding RIP-relative LEAs directly from section bytes.
"""
from pathlib import Path
import os
import re
import runpy
import subprocess
import sys
import tempfile

scripts = Path(__file__).resolve().parent
port = runpy.run_path(str(scripts / 'verify-port-asm.py'))
need = port['need']
need(len(sys.argv) == 2, __doc__)
efi = Path(sys.argv[1]).resolve()
ins, secs, size = port['disasm'](efi), port['sections'](efi), port['boot_stack_bytes']()
_, checked_top = port['check'](ins, secs, size)
sites = [pc for i, (pc, text) in enumerate(ins) if text == 'mov rsp,rax' and
         [t for _, t in ins[i+1:i+4]] == ['xor ebp,ebp', 'call rcx', 'ud2']]
need(len(sites) == 1, 'missing or ambiguous stack switch')
pc, = sites
sec = port['section_of'](secs, pc - 21, 30)
need(sec and sec[0] == '.text' and 'CODE' in sec[3], 'switch outside .text')
with tempfile.TemporaryDirectory() as d:
    work = Path(d)
    blob = work / 'text.bin'
    subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', efi, blob], check=True)
    offset = pc - sec[1]
    text = blob.read_bytes()
    targets = []
    for back, reg in [(21, 0x05), (14, 0x0d), (7, 0x3d)]:
        lea = text[offset-back:offset-back+7]
        need(len(lea) == 7 and lea[:3] == bytes([0x48, 0x8d, reg]), 'unexpected LEA')
        targets.append(pc-back+7 + int.from_bytes(lea[3:], 'little', signed=True))
    top, entry, arg = targets
    # The parked BootInfo begins at an aligned static address. Check the
    # first word, not its type, full extent, initialization, or contents.
    def valid_arg(addr):
        data = port['section_of'](secs, addr, 8)
        return (addr % 8 == 0 and data is not None and 'CODE' not in data[3]
                and 'READONLY' not in data[3]
                and (addr + 8 <= top - size - port['PAGE'] or addr >= top))
    need(valid_arg(arg), 'boot argument not aligned writable data outside BSP stack and guard')
    for bad in (entry, arg + 1, top - 8, top - size - port['PAGE']):
        need(not valid_arg(bad), 'accepted misplaced boot argument')
    fn = port['section_of'](secs, entry)
    need(top == checked_top and fn and 'CODE' in fn[3], 'LEA target mismatch')
    code = list(text[offset:offset+9])
    proof = scripts.parent / 'proofs/lean/RkProofs/UefiStack.lean'
    witness = work / 'Witness.lean'
    def verify(code, top):
        witness.write_text(proof.read_text() + f'''
theorem linked : UefiStack.contract {code} {pc} {top} {entry} {size} :=
  UefiStack.handoff _ _ _ _ (by decide) (by decide) (by decide)
#print axioms linked
''')
        return subprocess.run(['lean', '-DwarningAsError=true', witness], cwd=proof.parent,
                              env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"),
                              text=True, capture_output=True)
    ok = verify(code, top)
    need(ok.returncode == 0, ok.stdout + ok.stderr)
    audit = re.search(r"'linked' depends on axioms: \[([^\]]*)\]", ok.stdout)
    need(audit and set(audit[1].split(', ')) <= {'propext', 'Quot.sound', 'Classical.choice'},
         'unexpected axiom audit: ' + ok.stdout)
    for name, result, reason in [('call register', verify(code[:6]+[0xd0]+code[7:], top), 'Type mismatch'),
                                 ('stack alignment', verify(code, top-1), 'is false')]:
        need(result.returncode and reason.lower() in result.stdout.lower(),
             f'mutant {name} not rejected as expected: {result.stdout}')
    print(f'UEFI stack Lean PASS: switch {pc:#x}, top {top:#x}, entry {entry:#x}, argument {arg:#x}, 2 Lean mutants and 4 argument controls rejected')
