#!/usr/bin/env python3
"""Partition executable virtual ranges. Debug names are not proof evidence.

Generate a candidate ledger with --output FILE. For --require-map FILE supply
{efi_sha256, pdb_sha256, obligations: [{rva, size, procedure, kind, reference}, ...]}.
One row per procedure index per span, or null for an unnamed span.
Any trusted alias makes the whole interval count as trusted, once.
Kinds are proof-obligation and trust-assumption. References name review items,
not proof results. Every interval, even unnamed padding, must be classified.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    with path.open('rb') as src:
        return hashlib.file_digest(src, 'sha256').hexdigest()


def partition(sections, procedures, publics=()):
    # Use record IDs, not names: identical labels and folded code can alias.
    events = defaultdict(lambda: defaultdict(list))
    sizes = {index: size for index, _, _, size in sections}
    if not sizes or len(sizes) != len(sections) or not procedures:
        raise ValueError('missing or ambiguous executable inventory')
    for i, (section, start, size, name) in enumerate(procedures):
        if (section not in sizes or start < 0 or size <= 0 or not name
                or start + size > sizes[section]):
            raise ValueError(f'procedure outside executable range: {procedures[i]}')
        events[section][start].append((i, True))
        events[section][start + size].append((i, False))
    # A public label marks a point, not the extent of an assembly stub.
    labels = defaultdict(list)
    for section, offset, label in publics:
        if section not in sizes:
            continue
        if not 0 <= offset < sizes[section]:
            raise ValueError('executable public label outside section')
        labels[section, offset].append(label)
        events[section].setdefault(offset, [])
    spans = []
    totals = dict(unnamed=0, single=0, multiple=0)
    end = 0
    for index, name, base, size in sorted(sections, key=lambda s: s[2]):
        if size <= 0 or base < end or base + size > 2**32:
            raise ValueError('invalid or overlapping executable sections')
        end = base + size
        active = set()
        pos = 0
        for boundary in sorted({*events[index], size}):
            if boundary > pos:
                key = ('unnamed', 'single', 'multiple')[min(2, len(active))]
                totals[key] += boundary - pos
                spans.append(dict(section=name, rva=base + pos, size=boundary - pos,
                                  procedures=sorted(active),
                                  labels_at_start=sorted(labels[index, pos])))
            for i, entering in events[index][boundary]:
                if entering:
                    active.add(i)
                else:
                    active.remove(i)
            pos = boundary
        if active:
            raise ValueError('unterminated procedure')
    if sum(totals.values()) != sum(sizes.values()):
        raise ValueError('incomplete partition')
    return spans, totals


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate JSON field')
    return obj


def check_map(report, ledger):
    if not isinstance(ledger, dict) or set(ledger) != {'efi_sha256', 'pdb_sha256', 'obligations'}:
        raise ValueError('invalid obligation ledger')
    for key in ('efi_sha256', 'pdb_sha256'):
        if ledger[key] != report[key]:
            raise ValueError('stale ' + key)
    pending = {(s['rva'], s['size'], proc) for s in report['spans']
               for proc in s['procedures'] or [None]}
    trusted = set()
    if not isinstance(ledger['obligations'], list):
        raise ValueError('expected obligation list')
    counts = {'proof-obligation': 0, 'trust-assumption': 0}
    for item in ledger['obligations']:
        if (not isinstance(item, dict) or set(item) != {'rva', 'size', 'procedure', 'kind', 'reference'}
                or (item['procedure'] is not None and type(item['procedure']) is not int)
                or type(item['rva']) is not int or type(item['size']) is not int
                or not isinstance(item['kind'], str) or item['kind'] not in counts
                or not isinstance(item['reference'], str) or not item['reference'].strip()):
            raise ValueError('malformed obligation')
        key = (item['rva'], item['size'], item['procedure'])
        if key not in pending:
            raise ValueError(f'duplicate or unknown interval/alias {key}')
        pending.remove(key)
        if item['kind'] == 'trust-assumption':
            trusted.add(item['rva'])
    if pending:
        raise ValueError(f'{len(pending)} unmapped executable obligations')
    for span in report['spans']:
        kind = 'trust-assumption' if span['rva'] in trusted else 'proof-obligation'
        counts[kind] += span['size']
    return counts


def inventory(efi, pdb):
    import linked_identity, linked_functions, linked_sections, linked_publics
    hashes = digest(efi), digest(pdb)
    identity = linked_identity.check(efi, pdb)
    sections = linked_sections.extract(efi)
    procedures = sorted(linked_functions.extract(pdb))
    spans, totals = partition(sections, procedures, linked_publics.extract(pdb))
    if not any(s['labels_at_start'] for s in spans if s['section'] == '.kentry'):
        raise ValueError('missing entry labels')
    if hashes != (digest(efi), digest(pdb)):
        raise ValueError('artifacts changed during extraction')
    return dict(efi_sha256=hashes[0], pdb_sha256=hashes[1], identity=identity,
                sections=sections, procedures=procedures, spans=spans, bytes=totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('efi', type=Path)
    parser.add_argument('pdb', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--require-map', type=Path)
    args = parser.parse_args()
    report = inventory(args.efi, args.pdb)
    if args.require_map:
        ledger = json.loads(args.require_map.read_text(), object_pairs_hook=unique_object)
        print('Mapped bytes:', check_map(report, ledger))
    with args.output.open('x') as out:
        json.dump(report, out, sort_keys=True, separators=(',', ':'))
        out.write('\n')
    print(f"Linked inventory: {len(report['procedures'])} procedure records, "
          f"{len(report['spans'])} intervals, bytes {report['bytes']}. No verification claim.")


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f'linked-inventory: {exc}')
