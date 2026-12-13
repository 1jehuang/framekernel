#!/usr/bin/env python3
"""Match pinned Form emission to the assembler input and optional linked EFI."""
import argparse
import re
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=Path)
parser.add_argument('--efi', type=Path)
parser.add_argument('--generate', action='store_true')
parser.add_argument('--require-dynamic', action='store_true')
args = parser.parse_args()
if args.require_dynamic and not args.efi:
    parser.error('--require-dynamic requires --efi')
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
# Check the literal consumed by SysVDisp8.decoded, even without an EFI.
model = source.parents[3] / 'proofs/lean/RkProofs/SysVDisp8.lean'
match = re.search(r'def bytes : List Nat :=\s*\[([0-9a-fx,\s]+)\]', model.read_text())
if not match:
    raise SystemExit('missing Form adapter byte declaration')
arg_loads = bytes(int(x.strip(), 0) for x in match[1].split(','))
if arg_loads != bytes.fromhex('488b07 488b7708 488b5710 488b4f18 4c8b4720 4c8b4f28'):
    raise SystemExit('Form adapter load bytes drifted')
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
        loads = arg_loads + bytes.fromhex('48 89 c7 e9')  # mov rdi,rax; jmp rel32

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

        # Pin the two known optimized caller windows. The non-leasing worker
        # constant-folds freshness to false; never accept that in the SMP test.
        # Byte evidence only: no claim about reachability or stack provenance.
        stack = model.with_name('StackMov.lean')
        literal = re.search(r'def bytes : List Nat :=\s*\[([0-9a-fx,\s]+)\]', stack.read_text())
        if not literal:
            raise SystemExit('missing stack store declaration')
        stores = bytes(int(x.strip(), 0) for x in literal[1].split(','))
        if len(stores) != 72:
            raise SystemExit('unexpected paired store length')

        def paired(text, dynamic):
            first = bytes.fromhex('488d7c2440 e8')
            mid = bytes.fromhex('4889442430 0fb6cb 48894c2438 4839c8')
            mid += bytes.fromhex('0f85' if dynamic else '75')
            width = 4 if dynamic else 1
            second = bytes.fromhex('4420f5 4420fd 4420e5') if dynamic else b''
            second += bytes.fromhex('488d7c2470 e8')
            last = bytes.fromhex('4889442430')
            last += bytes.fromhex('400fb6cd 48894c2438 4839c8 75' if dynamic else
                                  '48c744243800000000 4885c0 75')
            def target(pos, n):
                return pos + n + int.from_bytes(text[pos:pos+n], 'little', signed=True)
            hits = []
            for m in re.finditer(re.escape(first), text):
                if dynamic and text[m.start()-len(stores):m.start()] != stores:
                    continue
                a = m.end()
                b = a + 4 + len(mid)
                c = b + width + len(second)
                d = c + 4 + len(last)
                if (text[a+4:b] != mid or text[b+width:c] != second or
                        text[c+4:d] != last or d >= len(text) or
                        target(a, 4) != entry or target(c, 4) != entry):
                    continue
                fail = target(d, 1)
                if fail <= d + 1 or target(b, width) != fail:
                    continue
                # Shared assertion block ending in call; ud2. Ignore RIP-relative
                # data locations and the assertion helper's link displacement.
                if (text[fail:fail+3] == bytes.fromhex('488d05') and
                        text[fail+7:fail+23] == bytes.fromhex('4889442428 48c74424202d000000 4c8d') and
                        text[fail+28:fail+41] == bytes.fromhex('488d542430 4c8d442438 31c9 e8') and
                        text[fail+45:fail+47] == b'\x0f\x0b'):
                    checks = [a-2, a, b-1, b, c-2, c, d-2, d-1, d, fail+45]
                    if dynamic:
                        # Eight disp8 stores, followed by four disp32 stores.
                        start = m.start() - len(stores)
                        checks.extend(start + i for i in range(4, 40, 5))
                        checks.extend(start + i for i in range(44, 72, 8))
                    hits.append(checks)
            return hits

        sites = paired(image, True)
        mode = 'dynamic'
        if not sites and not args.require_dynamic:
            sites = paired(image, False)
            mode = 'constant-false assignment'
        if len(sites) != 1:
            raise SystemExit('missing or ambiguous paired Form caller checks')
        for index in sites[0]:
            bad = bytearray(image)
            bad[index] ^= 1
            if paired(bad, True) or paired(bad, False):
                raise SystemExit(f'paired Form caller mutation survived at {index}')
        print(f'linked Form caller: {mode}; {len(sites[0])} mutations rejected')
