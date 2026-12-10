#!/usr/bin/env python3
"""Check the recorded local run offline. Exit 0 verified, 1 invalid, 2 unavailable."""
import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / 'docs/evidence/jcode-worker-70b38ad08.json'
SERIAL = 'guest/qemu-rustc.serial.log'


RUN_SERIAL = 'run/qemu-rustc.serial.log'
RUN_FILES = ('revision', 'run/esp/EFI/BOOT/BOOTX64.EFI', RUN_SERIAL,
             'run/rustc-rootfs/workspace/j-target/debug/jcode')


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError(f'duplicate field {key!r}')
        fields[key] = value
    return fields


def check(root, manifest):
    artifacts = manifest.get('artifacts') if isinstance(manifest, dict) else None
    if not isinstance(artifacts, dict) or any(
            not isinstance(entry, dict) or type(entry.get('bytes')) is not int
            or entry['bytes'] < 0 or not isinstance(entry.get('sha256'), str)
            or not re.fullmatch('[0-9a-f]{64}', entry['sha256']) for entry in artifacts.values()):
        print('INVALID manifest: expected nonnegative integer sizes and SHA-256 digests')
        return 1
    schema = manifest.get('schema', 1)
    serial_name = RUN_SERIAL if schema == 2 else SERIAL
    if type(schema) is not int or schema not in (1, 2) or (schema == 2 and (
            set(manifest.get('artifacts', {})) != set(RUN_FILES)
            or not isinstance(manifest.get('revision'), str)
            or not re.fullmatch('[0-9a-f]{40}', manifest['revision']))):
        print('INVALID manifest: expected complete worker bundle and full revision')
        return 1
    markers = manifest.get('serial_markers')
    if (serial_name not in manifest.get('artifacts', {}) or not isinstance(markers, list)
            or not markers or not all(isinstance(m, str) and m.strip() for m in markers)):
        print('INVALID manifest: serial artifact and nonempty acceptance markers required')
        return 1
    missing = invalid = False
    for name, expected in manifest['artifacts'].items():
        path = root / name
        try:
            with path.open('rb') as stream:
                digest = hashlib.sha256()
                captured = bytearray() if name == serial_name or (schema == 2 and name == 'revision') else None
                size = 0
                for block in iter(lambda: stream.read(1024 * 1024), b''):
                    digest.update(block)
                    size += len(block)
                    if size > expected['bytes']:
                        break
                    if captured is not None:
                        captured.extend(block)
                ok = size == expected['bytes'] and digest.hexdigest() == expected['sha256']
                if ok and schema == 2 and name == 'revision':
                    ok = captured == (manifest['revision'] + '\n').encode()
                if ok and name == serial_name:
                    ok = all(marker.encode() in captured for marker in manifest['serial_markers'])
                    if ok and schema == 2:
                        # Use the live runner's required set and exact-line rules.
                        # A manifest may add markers, not remove prerequisites.
                        ok = subprocess.run(
                            ['bash', str(REPO / 'scripts/check-sandbox-receipts.sh'), '/dev/stdin'],
                            input=captured, check=False).returncode == 0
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
    parser.add_argument('--manifest', type=Path, default=MANIFEST, help='trusted evidence manifest')
    args = parser.parse_args()
    try:
        record = json.loads(args.manifest.read_text(), object_pairs_hook=unique_fields)
    except ValueError as exc:
        parser.exit(1, f'INVALID manifest: {exc}\n')
    raise SystemExit(check(args.root or REPO / record['artifact_root'], record))
