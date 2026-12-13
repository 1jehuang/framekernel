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
import struct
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

def relocation_slots(b):
    # Use the directory declared by the optional header, not a symbol dump.
    pe, = struct.unpack_from('<I', b, 60)
    opt = pe + 24
    length, = struct.unpack_from('<H', b, pe + 20)
    need(length >= 160 and b[opt:opt+2] == b'\x0b\x02', 'expected PE32+ directory')
    base, = struct.unpack_from('<Q', b, opt + 24)
    size, = struct.unpack_from('<I', b, opt + 56)
    count, = struct.unpack_from('<I', b, opt + 108)
    start, n = struct.unpack_from('<II', b, opt + 152)
    need(count > 5 and 0 < n and start + n <= size, 'missing relocation directory')
    indices = [i for i, s in enumerate(secs) if s[1] < base + start + n and base + start < s[1] + s[2]]
    need(len(indices) == 1, 'ambiguous relocation directory')
    i, = indices
    need(secs[i][:3] == ('.reloc', base + start, n), 'unexpected relocation extent')
    raw, pos = struct.unpack_from('<II', b, opt + length + 40*i + 16)
    end = pos + n
    need(n <= raw and end <= len(b), 'truncated relocation data')
    while pos < end:
        need(pos + 8 <= end, 'partial block header')
        page, block = struct.unpack_from('<II', b, pos)
        need(8 <= block <= end - pos and block % 2 == 0, 'bad relocation block')
        for at in range(pos + 8, pos + block, 2):
            v, = struct.unpack_from('<H', b, at)
            if v >> 12 == 0:
                continue
            slot = page + (v & 4095)
            need(v >> 12 == 10 and slot + 8 <= size, 'invalid DIR64')
            need(slot + 8 <= start or start + n <= slot, 'self-modifying directory')
            yield base + slot, pos, at, base
        pos += block

def checked_slots(image):
    records = list(relocation_slots(image))
    need(records and min(records)[0] >= sec[1] + sec[2], 'relocation not strictly after .text')
    return records

image = efi.read_bytes()
records = checked_slots(image)
slots = [r[0] for r in records]
# Redirect the final real record, so checking only the first block cannot pass.
_, block_pos, entry_pos, base = records[-1]
for addr in (pc - 28, pc + 8):
    bad = bytearray(image)
    struct.pack_into('<I', bad, block_pos, (addr - base) & ~4095)
    struct.pack_into('<H', bad, entry_pos, 0xa000 | ((addr - base) & 4095))
    try:
        checked_slots(bad)
    except port['Fail'] as e:
        need(str(e) == 'relocation not strictly after .text', 'unexpected failure: ' + str(e))
    else:
        raise port['Fail']('accepted relocation overlapping handoff')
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
    # Conservative upper bound, not a claim that the pointer identifies
    # the intended static or that the firmware initialized its contents.
    boot = (scripts.parent / 'crates/boot-uefi/src/boot.rs').read_text()
    for prop, bound in [('size_of', 4096), ('align_of', 8)]:
        guard = f'const _: () = assert!(core::mem::{prop}::<hal::boot::BootInfo>() <= {bound});'
        need(boot.splitlines().count(guard) == 1, 'review BootInfo ' + prop)
    extent = 4096
    def valid_arg(addr):
        data = port['section_of'](secs, addr, extent)
        return (addr % 8 == 0 and data is not None and 'CODE' not in data[3]
                and 'READONLY' not in data[3]
                and (addr + extent <= top - size - port['PAGE'] or addr >= top))
    need(valid_arg(arg), 'boot argument not aligned writable data outside BSP stack and guard')
    guard_start = top - size - port['PAGE']
    for bad in (entry, arg + 1, top - 8, guard_start, guard_start - 8):
        need(not valid_arg(bad), 'accepted misplaced boot argument')
    fn = port['section_of'](secs, entry)
    need(top == checked_top and fn and 'CODE' in fn[3], 'LEA target mismatch')
    code = list(text[offset:offset+9])
    proof = scripts.parent / 'proofs/lean/RkProofs/UefiStack.lean'
    phys = (scripts.parent / 'crates/hal/src/phys.rs').read_text()
    literal, = re.findall(r'^pub const DIRECT_MAP_BASE: u64 = (0x[0-9a-fA-F_]+);$', phys, re.M)
    direct = int(literal, 16)
    witness = work / 'Witness.lean'
    pre = list(text[offset-21:offset])
    def verify(code, top, prefix=pre):
        witness.write_text(proof.read_text() + f'''
theorem linked : UefiStack.operands {prefix} {pc} {top} {entry} {arg} ∧
    UefiStack.contract {code} {pc} {top} {entry} {size} :=
  ⟨by decide, UefiStack.handoff _ _ _ _ (by decide) (by decide) (by decide)⟩
theorem parked (slide : Nat) (aligned : slide % 16 = 0)
    (fits : {max(pc + 9, top, entry + 1, arg + extent)} + slide < 2^64) :
    UefiStack.operands {prefix} ({pc} + slide) ({top} + slide) ({entry} + slide) ({arg} + slide) ∧
    ∀ s : UefiStack.State, s.rip = {pc} + slide → s.rdi = {arg} + slide →
      ∃ t, UefiStack.run {code} ({top} + slide) ({entry} + slide) s = some t ∧
        t.rip = {entry} + slide ∧ t.rdi = {arg} + slide ∧
        ∀ i, i < {extent} → t.mem ({arg} + slide + i) = s.mem ({arg} + slide + i) := by
  refine ⟨UefiStack.operands_slide linked.1 slide (by omega) (by omega) (by omega), ?_⟩
  exact UefiStack.preserves_argument
    (UefiStack.handoff ({pc} + slide) ({top} + slide) ({entry} + slide) {size}
      (by omega) (by decide) (by omega)) ({arg} + slide) (by omega)
theorem stable (slide i : Nat) (hi : i < 30) (xs : List (Nat × (Nat → UInt8)))
    (later : ∀ x ∈ xs, {min(slots)} ≤ x.1) (m : Nat → UInt8) :
    UefiStack.patches slide xs m ({pc - 21} + i + slide) = m ({pc - 21} + i + slide) :=
  UefiStack.untouched slide {min(slots)} _ xs later (by omega) m
theorem directAlias (a : Nat) (h : a < 255 * 2^39) :
    let hi := a + {direct}
    hi < 2^64 ∧ hi / 2^39 % 512 = a / 2^39 + 256 ∧
      hi / 2^39 % 512 < 511 ∧ hi % 2^39 = a % 2^39 := UefiStack.mirror a h
#print axioms directAlias
#print axioms stable
#print axioms parked
''')
        return subprocess.run(['lean', '-DwarningAsError=true', witness], cwd=proof.parent,
                              env=dict(os.environ, PATH=f"{Path.home()}/.elan/bin:{os.environ['PATH']}"),
                              text=True, capture_output=True)
    ok = verify(code, top)
    need(ok.returncode == 0, ok.stdout + ok.stderr)
    for name in ('stable', 'parked', 'directAlias'):
        audit = re.search(rf"'{name}' depends on axioms: \[([^\]]*)\]", ok.stdout)
        need(audit and set(audit[1].split(', ')) <= {'propext', 'Quot.sound', 'Classical.choice'},
             'unexpected axiom audit: ' + ok.stdout)
    print(f'UEFI: all {len(slots)} DIR64 slots after .text; first {min(slots):#x}; two overlaps rejected')
    # Keep the decoded target consistent so alignment alone must reject it.
    misaligned = pre.copy()
    misaligned[3:7] = (top - 1 - (pc - 14)).to_bytes(4, 'little', signed=True)
    for name, result, reason in [('call register', verify(code[:6]+[0xd0]+code[7:], top), 'Type mismatch'),
                                 ('stack alignment', verify(code, top-1, misaligned), 'is false')]:
        need(result.returncode and reason.lower() in result.stdout.lower(),
             f'mutant {name} not rejected as expected: {result.stdout}')
    for i in (2, 3, 9, 13, 16, 20):
        bad = pre.copy()
        bad[i] ^= 0x80 if i in (13, 20) else 1
        result = verify(code, top, bad)
        need(result.returncode and 'is false' in result.stdout,
             f'LEA mutation at byte {i} not rejected: {result.stdout}')
    print(f'UEFI stack Lean PASS: switch {pc:#x}, top {top:#x}, entry {entry:#x}, argument {arg:#x}, 8 Lean mutants and 5 argument controls rejected')
