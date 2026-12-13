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
