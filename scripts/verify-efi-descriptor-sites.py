#!/usr/bin/env python3
"""Guard the Rust loader wiring assumed by the Verus EFI descriptor proof.

This is a source drift check, not a proof of firmware, pointer validity or
Rust name resolution. Keep the reviewed sequence contiguous so rebinding a
layout argument or count between validation and use requires review too.
"""
import argparse
import re
from pathlib import Path

LOADER = Path(__file__).resolve().parents[1] / 'crates/boot-uefi/src/uefi.rs'

# Ignore formatting, line comments and error message text. Fail closed on
# block comments rather than treating commented-out calls as live code.
def normalize(source):
    tokens = []
    for token in re.findall(r'//[^\n]*|/\*|"(?:\\.|[^"\\])*"|\w+|\S', source):
        if token == '/*':
            raise ValueError('block comment requires loader gate review')
        if not token.startswith('//'):
            tokens.append('""' if token.startswith('"') else token)
    return ' '.join(tokens)


STEPS = {
    'firmware layout': '''
        for _attempt in 0..4 {
            let mut map_size = core::mem::size_of::<MemoryMapBuf>();
            let mut map_key = 0usize;
            let mut desc_size = 0usize;
            let mut desc_ver = 0u32;
            let buf_ptr = unsafe { (&raw mut MEMORY_MAP_BUF.0) as *mut u8 };
            let status = unsafe {
                (bs.get_memory_map)(&mut map_size, buf_ptr, &mut map_key,
                                    &mut desc_size, &mut desc_ver,)
            };
            if status != EFI_SUCCESS { return Err(""); }
            let buf_len = core::mem::size_of::<MemoryMapBuf>();
            let desc_min = core::mem::size_of::<EfiMemoryDescriptor>();
    ''',
    'checked count': '''
        let count = hal::boot::efi_map_count(map_size, buf_len, desc_size, desc_min, desc_ver)
            .ok_or("")?;
    ''',
    'checked offset and read': '''
        let read_desc = |i| {
            let off = hal::boot::efi_desc_offset(map_size, buf_len, desc_size, desc_min, i)?;
            Some(unsafe { core::ptr::read_unaligned(buf_ptr.add(off) as *const EfiMemoryDescriptor) })
        };
    ''',
    'disjointness bound': '''
        if !hal::boot::efi_ranges_disjoint(count, |i| {
            read_desc(i).map(|d| (d.physical_start, d.number_of_pages))
        }) { return Err(""); }
    ''',
    'reservation bound': '''
        if !(0..count).filter_map(read_desc).any(|d| {
            hal::boot::efi_loader_owns_page(d.ty, d.attribute, d.physical_start,
                                           d.number_of_pages, trampoline,)
        }) { return Err(""); }
    ''',
    'import bound': '''
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status == EFI_SUCCESS {
            for i in 0..count {
                let desc = read_desc(i).ok_or("")?;
    ''',
}


def check(source):
    code = normalize(source)
    loader = 'fn exit_boot_services_and_collect_info ('
    if code.count(loader) != 1:
        raise ValueError('expected one UEFI loader')
    body = code.split(loader)[1]
    pos = body.find('for _attempt ')
    for name, fragment in STEPS.items():
        expected = normalize(fragment)
        if pos < 0 or not body.startswith(expected + ' ', pos):
            raise ValueError(f'loader drift: {name}')
        pos += len(expected) + 1
    # Catch extra calls or buffer accesses outside the reviewed sequence.
    reviewed = normalize(" ".join(STEPS.values())).split()
    actual = code.split()
    for symbol in ('efi_map_count', 'efi_desc_offset', 'read_desc', 'buf_ptr', 'read_unaligned'):
        if actual.count(symbol) != reviewed.count(symbol):
            raise ValueError(f'unreviewed use of {symbol}')


def selftest(source):
    mutations = {
        '&mut desc_size,': '&mut map_size,',
        'desc_min, desc_ver)': 'desc_min, 1)',
        'efi_map_count(map_size, buf_len': 'efi_map_count(map_size, map_size',
        'efi_desc_offset(map_size, buf_len, desc_size': 'efi_desc_offset(map_size, buf_len, desc_min',
        'desc_min, i)?': 'desc_min, i + 1)?',
        'buf_ptr.add(off)': 'buf_ptr.add(i * desc_min)',
        'efi_ranges_disjoint(count,': 'efi_ranges_disjoint(count + 1,',
        '(0..count)': '(0..=count)',
        'for i in 0..count': 'for i in 0..=count',
        'let read_desc =': 'let count = count + 1; let read_desc =',
        'return Ok(info);': 'read_desc(count); return Ok(info);',
    }
    for old, new in mutations.items():
        if source.count(old) != 1:
            raise ValueError(f'stale selftest anchor: {old}')
        try:
            check(source.replace(old, new))
        except ValueError:
            continue
        raise ValueError(f'missed mutation: {new}')
    print(f'EFI descriptor selftest: rejected {len(mutations)} mutations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true', help='also reject in-memory loader mutations')
    args = parser.parse_args()
    try:
        source = LOADER.read_text()
        check(source)
        if args.selftest:
            selftest(source)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{LOADER}: {error}\n')
    print('EFI descriptor sites: matching layout, checked read and three count bounds OK')
