"""Prepare or replay a pre-measurement scope pin. Never authorizes admission."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = 'docs/SERVERLESS-RELEASE-CONTRACT.md'
REV = 'e9f6a4fb7cbd3b92136b9c13ebbf12ba9eabc8e8'
DIGEST = '07bf79e30eae22a09350d04aef7137843ea04ec4a1e110a9144e2701fbb1993b'


def check_contract(data):
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('release contract changed: review and repin before measurement')


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def digest(path):
    with path.open('rb') as stream:
        if not stream.read(1):
            raise ValueError(f'empty input: {path}')
        stream.seek(0)
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def record(efi, rootfs, hardware, stage):
    rev = git('rev-parse', 'HEAD').decode().strip()
    if git('status', '--porcelain', '--untracked-files=normal'):
        raise ValueError('use a clean candidate checkout with evidence outside the tree')
    check_contract(git('show', f'{rev}:{CONTRACT}'))
    return dict(candidate=rev, contract_revision=REV, contract_sha256=DIGEST,
                efi_sha256=digest(efi), rootfs_sha256=digest(rootfs),
                hardware_firmware_sha256=digest(hardware),
                intended_stage=stage, admission='closed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['selftest', 'prepare', 'check'])
    parser.add_argument('--efi', type=Path)
    parser.add_argument('--rootfs', type=Path, help='exact boot root image containing the worker and tools')
    parser.add_argument('--hardware', type=Path)
    parser.add_argument('--stage', choices=['operator', 'allowlist', 'untrusted'])
    parser.add_argument('--record', type=Path)
    args = parser.parse_args()
    check_contract((ROOT / CONTRACT).read_bytes())
    if args.action == 'selftest':
        try:
            check_contract((ROOT / CONTRACT).read_bytes().replace(b'100 ms', b'999 ms'))
        except ValueError:
            return
        raise ValueError('threshold change survived')
    if not all((args.efi, args.rootfs, args.hardware, args.stage, args.record)):
        parser.error('provide --efi, --rootfs, --hardware, --stage and --record')
    data = record(args.efi, args.rootfs, args.hardware, args.stage)
    encoded = (json.dumps(data, sort_keys=True, indent=2) + '\n').encode()
    if args.action == 'prepare':
        with args.record.open('xb') as out:
            out.write(encoded)
    elif args.record.read_bytes() != encoded:
        raise ValueError('candidate or inputs differ from scope pin')
    print('Scope identity only. Admission CLOSED. Separate approvals and evidence required.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc))
