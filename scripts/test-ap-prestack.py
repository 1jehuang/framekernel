#!/usr/bin/env -S uv run --script
# /// script
# dependencies = ["unicorn==2.1.4"]
# ///
"""Execute the production guard bytes with no mapped stack. Only MSRs are mocked."""
import re
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_MEM_WRITE
from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX,
                               UC_X86_REG_RIP, UC_X86_REG_RSP)

source = (Path(__file__).resolve().parents[1] / 'crates/hal/src/smp.rs').read_text()
array = source.split('const GUARD:', 1)[1].split('= [', 1)[1].split('];', 1)[0]
guard = bytes.fromhex(' '.join(re.findall(r'0x([\da-f]{2})', re.sub(r'//[^\n]*', '', array))))
start = 0x8080
claim = 0x8f18
base = 0x1fee00000  # exercise the high MSR half too
empty = 0xffffffff


def check(mode, actual, invited, accepted):
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    cpu.mem_map(0x8000, 4096)
    cpu.mem_write(start, guard)
    cpu.mem_write(claim, struct.pack('<I', invited))
    cpu.mem_write(0x8f4c, bytes([mode in ('promote', 'x2')]))
    apic = base | (0 if mode == 'disabled' else 0x800) | (0x400 if mode == 'x2' else 0)
    if mode == 'legacy':
        cpu.mem_map(base, 4096)
        cpu.mem_write(base + 32, struct.pack('<I', actual << 24))

    def step(u, pc, size, _):
        nonlocal apic
        op = bytes(u.mem_read(pc, size))
        if op == b'\x0f\x32':  # rdmsr
            index = u.reg_read(UC_X86_REG_RCX)
            assert index == 0x1b or (index == 0x802 and apic & 0x400)
            value = apic if index == 0x1b else actual
            u.reg_write(UC_X86_REG_RAX, value & empty)
            u.reg_write(UC_X86_REG_RDX, value >> 32)
        elif op == b'\x0f\x30':  # wrmsr
            assert mode == 'promote' and u.reg_read(UC_X86_REG_RCX) == 0x1b
            value = u.reg_read(UC_X86_REG_RAX) | (u.reg_read(UC_X86_REG_RDX) << 32)
            assert value == apic | 0x400
            apic = value
        else:
            return
        u.reg_write(UC_X86_REG_RIP, pc + size)

    def access(_, kind, addr, size, value, data):
        if kind == UC_MEM_WRITE:
            assert (addr, size) == (claim, 4), 'guard wrote outside invitation word'
        else:
            assert (addr, size) in {(claim, 4), (0x8f4c, 1), (base + 32, 4)}

    cpu.hook_add(UC_HOOK_CODE, step)
    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    cpu.reg_write(UC_X86_REG_RSP, 0xdead0000)
    end = start + len(guard)
    for expect in (accepted, False):  # replay the SIPI with the same mailbox
        cpu.emu_start(start, end, count=64)
        pc = cpu.reg_read(UC_X86_REG_RIP)
        assert (pc == end) == expect and cpu.reg_read(UC_X86_REG_RSP) == 0xdead0000
        if not expect:
            assert bytes(cpu.mem_read(pc - 1, 1)) == b'\xf4'
            cpu.emu_start(pc, end, count=8)  # even if HLT wakes, stay parked
            assert cpu.reg_read(UC_X86_REG_RIP) == pc
        assert struct.unpack('<I', cpu.mem_read(claim, 4))[0] == (empty if accepted else invited)


for mode in ('legacy', 'promote', 'x2'):
    for apic_id in range(255):
        check(mode, apic_id, apic_id, True)
        check(mode, apic_id, (apic_id + 1) % 255, False)
    check(mode, 254, empty, False)
    check(mode, 255, 255, False)
for mode in ('promote', 'x2'):
    for wide in (256, 0x107, 0x80000000, empty):
        check(mode, wide, wide & 255, False)
        check(mode, wide, wide, False)
check('disabled', 7, 7, False)
print('PASS: all 255 admissible IDs in legacy, promoted and x2APIC modes; mismatch, empty, wide-ID and replay controls')
