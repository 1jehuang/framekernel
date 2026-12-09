#!/usr/bin/env python3
"""Offline negative control: both independent guard checks agree internally,
but the copy and interrupt paths consult different bytes. Never boots a guest.
Usage: python3 scripts/test-entry-usercopy-compose.py EFI PDB
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

scripts = Path(__file__).resolve().parent
efi, pdb = map(Path, sys.argv[1:])
image = bytearray(efi.read_bytes())
pattern = rb'\x80\x3d.{4}\x00\x74\x03\x0f\x01\xcb\xfc\xe8.{4}\x80\x3d.{4}\x00\x74\x03\x0f\x01\xca'
windows = list(re.finditer(pattern, image, re.S))
if not windows:
    sys.exit('no copy windows found')
for window in windows:
    for operand in (2, 20):
        i = window.start() + operand
        d = int.from_bytes(image[i:i+4], 'little', signed=True)
        image[i:i+4] = (d + 1).to_bytes(4, 'little', signed=True)
with tempfile.TemporaryDirectory(dir=os.environ.get('JCODE_SCRATCH_DIR')) as scratch:
    mutant = Path(scratch) / 'never-boot.efi'
    mutant.write_bytes(image)
    p = subprocess.run([sys.executable, scripts/'verify-entry-asm.py', '--with-usercopy', mutant, pdb],
                       capture_output=True, text=True)
    if not p.returncode or 'PASS: both EFI copy sites' not in p.stdout or 'Fail: usercopy/interrupt SMAP guard mismatch:' not in p.stderr:
        sys.exit(f'unexpected verdict {p.returncode}: {p.stdout}\n{p.stderr}')
    print(f'PASS: internally consistent shift in {len(windows)} windows rejected at composition')
