#!/usr/bin/env python3
"""Compare recorded boot and media digests only, not attestation or runtime verification."""

import argparse
import re
from pathlib import Path

PATHS = ('esp/EFI/BOOT/BOOTX64.EFI', 'media')


def read_manifest(path):
    digests = {}
    for number, line in enumerate(path.read_text(encoding='ascii').splitlines(), 1):
        row = re.fullmatch(r'([0-9a-fA-F]{64})[ \t]+\*?(\S+)', line)
        if not row or row[2] not in PATHS:
            raise ValueError(f'{path}:{number}: invalid manifest row')
        name = row[2]
        if name in digests:
            raise ValueError(f'{path}:{number}: duplicate {name}')
        digests[name] = row[1].lower()
    for name in PATHS:
        if name not in digests:
            raise ValueError(f'{path}: missing {name}')
    return digests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manifests', type=Path, nargs=2, metavar='before.sha256')
    args = parser.parse_args()
    try:
        left, right = map(read_manifest, args.manifests)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{exc}\n')
    for name in PATHS:
        if left[name] != right[name]:
            parser.exit(1, f'recorded digest mismatch: {name}\n')
    print('Recorded boot and media digests match (no attestation or runtime verification).')


if __name__ == '__main__':
    main()
