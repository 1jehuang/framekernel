#!/usr/bin/env python3
"""Check the recorded local run offline. Exit 0 verified, 1 invalid, 2 unavailable."""
import argparse
import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / 'docs/evidence/jcode-worker-70b38ad08.json'
SERIAL = 'guest/qemu-rustc.serial.log'


def check(root, manifest):
    markers = manifest.get('serial_markers')
    if (SERIAL not in manifest.get('artifacts', {}) or not isinstance(markers, list)
            or not markers or not all(isinstance(m, str) and m.strip() for m in markers)):
        print('INVALID manifest: serial artifact and nonempty acceptance markers required')
        return 1
    missing = invalid = False
    for name, expected in manifest['artifacts'].items():
        path = root / name
        try:
            with path.open('rb') as stream:
                digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(block)
                ok = stream.tell() == expected['bytes'] and digest.hexdigest() == expected['sha256']
                if ok and name == SERIAL:
                    stream.seek(0)
                    serial = stream.read()
                    ok = all(marker.encode() in serial for marker in manifest['serial_markers'])
        except FileNotFoundError:
            print('ABSENT', name)
            missing = True
            continue
        except OSError:
            ok = False
        print('VERIFIED' if ok else 'INVALID', name)
        invalid |= not ok
    return 1 if invalid else 2 if missing else 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, help='override the local artifact directory')
    args = parser.parse_args()
    record = json.loads(MANIFEST.read_text())
    raise SystemExit(check(args.root or REPO / record['artifact_root'], record))
