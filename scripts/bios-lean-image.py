#!/usr/bin/env python3
"""Extract data (not instruction semantics) for a kernel-checked Lean certificate.

Only accept the GRUB ET_EXEC artifact, not a relocatable object or Rust source.
Trust boundary: this reader, ELF loading at p_paddr including zero-fill.
"""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import struct


def require(cond, why):
    if not cond:
        raise ValueError(why)


def symbols(data, names):
    """Read defined ELF64 .symtab entries from the same bytes as the LOADs."""
    shoff, = struct.unpack_from('<Q', data, 40)
    size, count = struct.unpack_from('<HH', data, 58)
    require(size == 64 and shoff + size*count <= len(data), 'invalid section headers')
    sections = [struct.unpack_from('<IIQQQQIIQQ', data, shoff+i*size) for i in range(count)]
    syms = {}
    for _, typ, _, _, off, length, link, _, _, entsize in sections:
        if typ != 2:  # SHT_SYMTAB
            continue
        require(entsize == 24 and length % 24 == 0 and off+length <= len(data), 'invalid symtab')
        require(link < count and sections[link][1] == 3, 'invalid symtab string table')
        start, n = sections[link][4:6]
        require(start+n <= len(data), 'truncated symtab string table')
        strings = data[start:start+n]
        for p in range(off, off+length, entsize):
            idx, _, _, section, addr, _ = struct.unpack_from('<IBBHQQ', data, p)
            if not section:
                continue
            end = strings.find(b'\0', idx)
            require(idx < n and end >= 0, 'invalid symbol name offset')
            name = bytes(strings[idx:end])
            if name in names:
                require(name not in syms, f'duplicate symbol {name!r}')
                syms[name] = addr
    require(all(s in syms for s in names), 'missing trampoline symbols')
    return [syms[s] for s in names]


def extract_bytes(data):
    require(data[:7] == b'\x7fELF\x02\x01\x01', 'need little-endian ELF64')
    kind, arch, ver, entry, phoff = struct.unpack_from('<HHIQQ', data, 16)
    require((kind, arch, ver) == (2, 62, 1), 'need post-fixup x86_64 ET_EXEC')
    size, count = struct.unpack_from('<HH', data, 54)
    require(size == 56 and phoff + size*count <= len(data), 'invalid program headers')
    loads = []
    for i in range(count):
        typ, flags, off, va, pa, fs, ms, _ = struct.unpack_from('<II6Q', data, phoff+i*size)
        if typ == 1:
            require(va == pa and fs <= ms and off+fs <= len(data), 'invalid identity LOAD')
            if not ms:
                continue
            require(all(va+ms <= old or old+n <= va for old, _, n, _, _ in loads), 'overlapping LOADs')
            loads.append((va, fs, ms, flags, off))

    def segment(a, n, *, flags, zero=False):
        for va, fs, ms, f, off in loads:
            if f & flags != flags or a < va:
                continue
            j = a - va
            if zero and fs <= j and j+n <= ms:
                return b''
            if not zero and j+n <= fs:
                return data[off+j:off+j+n]
        raise ValueError(f'{a:#x}+{n:#x}: missing required PT_LOAD bytes, permissions or zero-fill')

    names = (b'_start32 bios_long_mode bios_main bios_gdt bios_gdt_ptr BIOS_PML4 '
             b'BIOS_PDPT BIOS_PDS BIOS_BOOT_STACK BIOS_BOOT_STACK_TOP').split()
    start, long, main, gdt, gdtr, root, _, _, _, top = vals = symbols(data, names)
    require(start == entry and 0 < long-start < 4096 and root < top, 'invalid ELF entry/layout')
    segment(main, 1, flags=5)
    segment(root, top-root, flags=6, zero=True)
    # GDT descriptors can be marked accessed by the CPU. Bootstrap identity PTEs
    # are writable even though the load segment carrying these bytes is RX.
    chunks = [segment(start, long-start, flags=5), segment(long, 45, flags=5),
              segment(gdt, 24, flags=4) + segment(gdtr, 6, flags=4)]
    bounds = min(a for a, *_ in loads), max(a+n for a, _, n, _, _ in loads)
    return vals, chunks, bounds, sha256(data).hexdigest()


def extract(path):
    return extract_bytes(path.read_bytes())


def reader_controls(raw, entry, root):
    """Check refusal for specific reasons before any model proof is attempted."""
    phoff, = struct.unpack_from('<Q', raw, 32)
    size, count = struct.unpack_from('<HH', raw, 54)
    def load_for(addr):
        for i in range(count):
            p = phoff+i*size
            kind, _, _, va, _, _, ms, _ = struct.unpack_from('<II6Q', raw, p)
            if kind == 1 and va <= addr < va+ms:
                return p, va
        raise ValueError('missing control segment')
    code, _ = load_for(entry)
    scratch, va = load_for(root)
    cases = [
        ('wrong ELF entry', '<Q', 24, entry+1, 'invalid ELF entry'),
        ('nonidentity load', '<Q', code+24, entry+1, 'invalid identity LOAD'),
        ('nonexecutable entry', '<I', code+4, 4, 'missing required PT_LOAD'),
        ('readonly scratch', '<I', scratch+4, 4, 'missing required PT_LOAD'),
        ('scratch not zero-filled', '<Q', scratch+32, root-va+1, 'missing required PT_LOAD'),
    ]
    for name, fmt, off, value, expected in cases:
        bad = bytearray(raw)
        struct.pack_into(fmt, bad, off, value)
        try:
            extract_bytes(bad)
        except ValueError as exc:
            require(expected in str(exc), f'{name}: unexpected rejection: {exc}')
        else:
            raise ValueError(f'reader accepted {name}')
    print(f'ELF reader rejected {len(cases)} invalid loader layouts')


def cert(path, output, *, announce=True):
    vals, chunks, (lo, hi), digest = extract(path)
    def lit(xs):
        return '[' + ','.join(f'0x{x:02x}' for x in xs) + ']'
    text = ('import RkProofs.BiosTrace\nopen BiosImage BiosCertificate\n'
            'set_option maxRecDepth 4096\n'
            f'-- sha256 of post-fixup ELF: {digest}\n'
            'def image : Layout := ⟨' + ','.join(map(str, vals)) + '⟩\n'
            f'def elf : Elf := ⟨image,{lo},{hi},' + ','.join(map(lit, chunks)) + '⟩\n'
            'theorem valid : elf.Valid := by decide\n'
            'theorem linkedHandoff : type_of% (BiosTrace.handoff elf valid) := BiosTrace.handoff elf valid\n'
            '#print axioms linkedHandoff\n')
    output.write_text(text)
    if announce:
        print(f'BIOS ELF {digest}: {sum(map(len,chunks))} code/descriptor bytes, entry {vals[0]:#x}')


def mutant_certificates(path, folder):
    """Flip one byte in a private copy of the ELF, re-extract, then restore."""
    raw = path.read_bytes()
    vals, chunks, _, _ = extract_bytes(raw)
    reader_controls(raw, vals[0], vals[5])
    mutations = [
        ('invert_cpuid_branch', 0, '743131c9', 0, 0x75),
        ('huge_high_half', 0, '89cac1ea02', 4, 3),
        ('fallback_wrong_bound', 0, '81f90008000075da', 2, 0xff),
        ('skip_pae', 0, '83c8200d00060000', 2, 0),
        ('skip_nxe', 0, '0d000900000f30', 2, 1),
        ('stack_alignment', 1, '4883e4f0', 3, 0xf8),
        ('stale_mbi_high_half', 1, '89ff89f6', 3, 0xff),
        ('wrong_call_target', 1, '89f6e8', 3, None),
        ('non_long_gdt', 2, '009aaf00', 2, 0xcf),
    ]
    folder.mkdir()
    tmp = folder/'mutant.elf'
    shutil.copyfile(path, tmp)
    for name, region, seq, off, new in mutations:
        part, needle = chunks[region], bytes.fromhex(seq)
        require(raw.count(part) == 1 and part.count(needle) == 1, 'ambiguous mutant '+name)
        pos = raw.index(part)+part.index(needle)+off
        value = raw[pos] ^ 1 if new is None else new
        require(value != raw[pos], 'ineffective mutant '+name)
        with tmp.open('r+b') as f:
            f.seek(pos); f.write(bytes([value]))
        cert(tmp, folder/(name+'.lean'), announce=False)
        with tmp.open('r+b') as f:
            f.seek(pos); f.write(raw[pos:pos+1])
    tmp.unlink()


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('elf', type=Path)
    p.add_argument('output', type=Path)
    p.add_argument('--mutants', type=Path, metavar='NEW_DIRECTORY')
    args = p.parse_args()
    cert(args.elf, args.output)
    if args.mutants:
        mutant_certificates(args.elf, args.mutants)
