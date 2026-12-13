#!/usr/bin/env python3
"""Match pinned Form emission to the assembler input and optional linked EFI."""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=Path)
parser.add_argument('--efi', type=Path)
parser.add_argument('--generate', action='store_true')
args = parser.parse_args()
code = args.binary.read_bytes()
if not code:
    raise SystemExit('empty Form handback')
source = Path(__file__).resolve().parents[1] / 'crates/hal/src/form_handback.S'
asm = '.text\n.p2align 4\n.global rk_form_handback\nrk_form_handback:\n'
for start in range(0, len(code), 12):
    asm += '.byte ' + ', '.join(f'0x{x:02x}' for x in code[start:start+12]) + '\n'
if args.generate:
    source.write_bytes(asm.encode())
if source.read_bytes() != asm.encode():
    raise SystemExit('Form handback assembly drift')
if args.efi:
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / 'text'
        subprocess.run(['objcopy', '-O', 'binary', '-j', '.text', args.efi, raw], check=True)
        image = raw.read_bytes()
        def unique(text):
            return text.find(code) >= 0 and text.find(code) == text.rfind(code)

        if not unique(image):
            raise SystemExit('missing or duplicate Form handback bytes in EFI')
        offset = image.index(code)
        corrupt = bytearray(image)
        corrupt[offset + len(code) - 1] ^= 1
        if unique(corrupt) or unique(image + code):
            raise SystemExit('Form handback corruption or duplication survived')
        print(f'linked Form handback: {len(code)} bytes match')

        # Supported optimized Rust SysV adapter, starting with &words in RDI.
        # Save word zero in RAX until all loads through RDI have completed.
        # Fail closed on different lowering. This is a byte-level tripwire,
        # not a disassembly or proof about indirect control flow.
        loads = bytes.fromhex(
            '48 8b 07 '     # rax <- [rdi]
            '48 8b 77 08 '  # rsi <- [rdi+8]
            '48 8b 57 10 '  # rdx <- [rdi+16]
            '48 8b 4f 18 '  # rcx <- [rdi+24]
            '4c 8b 47 20 '  # r8  <- [rdi+32]
            '4c 8b 4f 28 '  # r9  <- [rdi+40]
            '48 89 c7 e9'   # rdi <- rax; jmp rel32
        )

        def adapter(text):
            start = text.find(loads)
            if start < 0 or start != text.rfind(loads):
                return None
            end = start + len(loads) + 4
            if end > len(text) or end + int.from_bytes(text[end-4:end], 'little', signed=True) != offset:
                return None
            return start

        entry = adapter(image)
        if entry is None:
            raise SystemExit('missing, duplicate or redirected Form SysV adapter')
        for index in (2, 6, 10, 14, 18, 22, 25, 26, 27):
            bad = bytearray(image)
            bad[entry + index] ^= 1
            if adapter(bad) is not None:
                raise SystemExit(f'Form adapter mutation survived at byte {index}')
        print('linked Form handback: six SysV loads and tail jump match; 9 mutations rejected')
