"""Executable spans for Framekernel's unsigned x64 LLD EFI images only."""

import pathlib
import re
import struct


_REQUIRED = {'.text', '.kentry'}


def _require(ok: bool, detail: str) -> None:
    if not ok:
        raise ValueError(f'invalid linked EFI: {detail}')


def _align(n: int, unit: int) -> int:
    return (n + unit - 1) // unit * unit


def extract(efi: pathlib.Path) -> list[tuple[int, str, int, int]]:
    """Return (one-based COFF section, name, RVA, VirtualSize) in table order."""
    return _parse(efi.read_bytes())


def _parse(data: bytes) -> list[tuple[int, str, int, int]]:
    _require(len(data) >= 64 and data[:2] == b'MZ', 'DOS header')
    pe, = struct.unpack_from('<I', data, 60)
    opt = pe + 24
    table = opt + 240
    _require(64 <= pe and pe % 4 == 0 and table <= len(data), 'PE offset')
    sig, machine, count, symbols, nsym, size, flags = struct.unpack_from(
        '<4sHH4xIIHH', data, pe
    )
    _require(sig == b'PE\0\0' and machine == 0x8664 and flags == 0x22, 'COFF header')
    _require(1 <= count <= 96 and symbols == nsym == 0 and size == 240, 'COFF layout')
    magic, code_size, entry, base, image_base, page, block = struct.unpack_from(
        '<H2xI8xIIQII', data, opt
    )
    image, headers, subsystem = struct.unpack_from('<II4xH', data, opt + 56)
    directories, = struct.unpack_from('<I', data, opt + 108)
    _require(magic == 0x20B and subsystem == 10 and directories == 16, 'PE32+ EFI header')
    _require(page == 4096 and block == 512, 'section/file alignment')
    _require(image_base % 65536 == 0 and image_base + image <= 1 << 64, 'image base')
    _require(headers == _align(table + count * 40, block) <= len(data), 'header extent')

    # Require contiguous, ordered LLD layout in both address spaces. Check
    # non-code sections too: their mappings must not alias executable bytes.
    next_rva = _align(headers, page)
    next_raw = headers
    names = set()
    spans = []
    backed = []
    text_size = 0
    for i in range(count):
        label, virtual, rva, raw_size, raw, aux, attrs = struct.unpack_from(
            '<8sIIII12sI', data, table + 40 * i
        )
        _require(re.fullmatch(rb'\.[A-Za-z0-9_]+\x00*', label) is not None, 'section name')
        name = label.rstrip(b'\0').decode('ascii')
        _require(name.lower() not in names and not any(aux), f'ambiguous section {name}')
        names.add(name.lower())
        _require(virtual > 0 and rva == next_rva, f'{name} virtual extent')
        _require(raw_size % block == 0 and raw_size <= _align(virtual, block), f'{name} raw size')
        _require(raw == (next_raw if raw_size else 0), f'{name} raw offset')
        next_raw += raw_size
        next_rva += _align(virtual, page)
        _require(next_raw <= len(data) and next_rva <= image, f'{name} out of bounds')
        backed.append((rva, rva + min(virtual, raw_size)))

        if attrs & 0x20000000:
            _require(not attrs & 0x80000000, f'{name} W+X')
            _require(name in _REQUIRED and attrs == 0x60000020, f'unexpected executable {name}')
            _require(raw_size >= virtual, f'{name} unbacked code')
            if name == '.text':
                _require(base == rva and rva <= entry < rva + virtual, 'code base or entry')
                text_size = raw_size  # LLD reports only .text in SizeOfCode.
            spans.append((i + 1, name, rva, virtual))
        else:
            _require(attrs in (0x40000040, 0xC0000040, 0x42000040, 0xC0000080),
                     f'{name} non-code attributes')

    _require(next_raw == len(data) and next_rva == image, 'file or image extent')
    _require({s[1] for s in spans} == _REQUIRED and code_size == text_size, 'code coverage')
    for i in range(directories):
        addr, length = struct.unpack_from('<II', data, opt + 112 + i * 8)
        if addr or length:
            _require(i in (5, 6) and length > 0 and any(
                lo <= addr and addr + length <= hi for lo, hi in backed
            ), f'data directory {i}')
    return spans


def selftest() -> None:
    """Exercise a nonconsecutive code pair, including raw alignment padding."""
    buf = bytearray(2048)
    pe = 64
    opt = pe + 24
    table = opt + 240
    struct.pack_into('<2s58xI', buf, 0, b'MZ', pe)
    struct.pack_into('<4sHH12xHH', buf, pe, b'PE\0\0', 0x8664, 3, 240, 0x22)
    struct.pack_into('<H2xI8xIIQII', buf, opt, 0x20B, 512, 4097, 4096, 65536, 4096, 512)
    struct.pack_into('<II4xH', buf, opt + 56, 16384, 512, 10)
    struct.pack_into('<I', buf, opt + 108, 16)
    for i, name in enumerate((b'.text', b'.data', b'.kentry')):
        struct.pack_into('<8sIIII12xI', buf, table + 40 * i, name, 31, 4096 * (i + 1),
                         512, 512 * (i + 1), 0xC0000040 if i == 1 else 0x60000020)
    if _parse(bytes(buf)) != [(1, '.text', 4096, 31), (3, '.kentry', 12288, 31)]:
        raise AssertionError('incorrect executable spans')
    for offset, value in (
        (60, 0xFFFFFFFF), (pe + 4, 0), (pe + 6, 97), (pe + 20, 0),
        (opt, 0), (opt + 16, 4127), (opt + 32, 0), (opt + 56, 8192),
        (opt + 60, 0), (opt + 68, 3), (opt + 112, 1),
        (table + 8, 513), (table + 36, 0xE0000020), (table + 40, b'.text'),
        (table + 40, b'.x\0junk'), (table + 52, 4096), (table + 60, 512),
        (table + 76, 0x60000020), (table + 80, b'.other'),
        (table + 88, 0), (table + 116, 0x40000040), (len(buf) - 1, b''),
    ):
        bad = buf.copy()
        if isinstance(value, bytes):
            bad[offset:offset + 8] = value.ljust(8, b'\0') if value else value
        else:
            struct.pack_into('<I', bad, offset, value)
        try:
            _parse(bytes(bad))
        except ValueError:
            continue
        raise AssertionError(f'accepted mutation at {offset}: {value!r}')
