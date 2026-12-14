"""Prepare or replay a pre-measurement scope pin. Never authorizes admission."""
import argparse
from contextlib import ExitStack
from datetime import date
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import unicodedata

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = 'docs/SERVERLESS-RELEASE-CONTRACT.md'
REV = 'e9f6a4fb7cbd3b92136b9c13ebbf12ba9eabc8e8'
DIGEST = '07bf79e30eae22a09350d04aef7137843ea04ec4a1e110a9144e2701fbb1993b'


def check_contract(data):
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError('release contract changed: review and repin before measurement')


def git(*args):
    return subprocess.check_output(['git', '--no-replace-objects', *args], cwd=ROOT)


def clean_revision():
    # cwd alone does not select the checkout when invoked from a Git hook.
    # A different repository can even have identical files but a different HEAD.
    for key in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
                'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE'):
        if key in os.environ:
            raise ValueError(f'ambient Git override: unset {key} before pinning or replay')
    if git('rev-parse', '--show-prefix') != b'\n':
        raise ValueError('scope requires its own candidate checkout')
    # A clean porcelain status can hide edits to assume-unchanged (lowercase)
    # or skip-worktree (S) entries. Require ordinary tracked files throughout.
    entries = git('ls-files', '-v', '-z').split(b'\0')
    if any(entry and not entry.startswith(b'H ') for entry in entries):
        raise ValueError('use a clean candidate checkout without hidden index entries')
    if git('status', '--porcelain', '--untracked-files=normal'):
        raise ValueError('use a clean candidate checkout with evidence outside the tree')
    rev = git('rev-parse', '--verify', 'HEAD^{commit}').decode().strip()
    # Porcelain compares filtered content and may ignore mode changes.
    # Check tracked files only; this does not attest ignored build outputs.
    for entry in git('ls-tree', '-rz', rev).split(b'\0')[:-1]:
        meta, name = entry.split(b'\t', 1)
        mode, kind, oid = meta.split()
        path = ROOT / os.fsdecode(name)
        info = path.lstat()
        if (kind != b'blob' or mode not in (b'100644', b'100755')
                or not stat.S_ISREG(info.st_mode) or path.resolve() != path
                or bool(info.st_mode & stat.S_IXUSR) != (mode == b'100755')):
            raise ValueError(f'raw candidate mismatch: {name!r}')
        h = hashlib.new({40: 'sha1', 64: 'sha256'}[len(oid)])
        h.update(b'blob %d\0' % info.st_size)
        with path.open('rb') as stream:
            while chunk := stream.read(1024 * 1024):
                h.update(chunk)
        if h.hexdigest().encode() != oid:
            raise ValueError(f'raw candidate mismatch: {name!r}')
    return rev


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def nonblocking(name, flags):
    return os.open(name, flags | os.O_NONBLOCK)


def read_evidence(path, limit):
    # Pins and worksheets are persisted records, never live streams. Bound
    # the read even if the file grows between stat and open.
    info = path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError('expected regular scope evidence')
    stamp = fingerprint(info)
    with open(path, 'rb', opener=nonblocking) as stream:
        if fingerprint(os.fstat(stream.fileno())) != stamp:
            raise ValueError('scope evidence changed before reading')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('scope evidence exceeds size limit or differs from scope pin')
        if (len(data) != info.st_size or fingerprint(os.fstat(stream.fileno())) != stamp
                or fingerprint(path.stat()) != stamp):
            raise ValueError('scope evidence changed during read')
    return data


def digest(stream):
    if not os.fstat(stream.fileno()).st_size:
        raise ValueError(f'empty input: {stream.name}')
    return hashlib.file_digest(stream, 'sha256').hexdigest()


def record(efi, rootfs, hardware, stage):
    inputs = (efi, rootfs, hardware)
    initial = [path.stat() for path in inputs]
    if not all(stat.S_ISREG(info.st_mode) for info in initial):
        raise ValueError('expected regular candidate files')
    stamps = [fingerprint(info) for info in initial]
    if len({stamp[:2] for stamp in stamps}) != len(inputs):
        raise ValueError('candidate files must be distinct')
    # Hold all three inodes across measurement. This catches ordinary staging
    # races, not a hostile filesystem or changes after the final observation.
    with ExitStack() as stack:
        streams = [stack.enter_context(open(path, 'rb', opener=nonblocking)) for path in inputs]

        def check_inputs():
            for path, stream, stamp in zip(inputs, streams, stamps):
                if (fingerprint(os.fstat(stream.fileno())) != stamp
                        or fingerprint(path.stat()) != stamp):
                    raise ValueError('candidate input changed during scope measurement')

        check_inputs()
        rev = clean_revision()
        check_contract(git('show', f'{rev}:{CONTRACT}'))
        efi_digest, rootfs_digest, hardware_digest = map(digest, streams)
        if len({efi_digest, rootfs_digest, hardware_digest}) != len(inputs):
            raise ValueError('candidate roles require distinct file contents')
        if clean_revision() != rev:
            raise ValueError('candidate changed during scope measurement')
        check_inputs()
    return dict(candidate=rev, contract_revision=REV, contract_sha256=DIGEST,
                efi_sha256=efi_digest, rootfs_sha256=rootfs_digest,
                hardware_firmware_sha256=hardware_digest,
                intended_stage=stage, admission='closed')


def worksheet(encoded):
    # Extract the rows only from the digest-pinned contract.
    contract = (ROOT / CONTRACT).read_bytes()
    check_contract(contract)
    rows = [line.split('|')[1].strip() for line in contract.decode().splitlines()
            if line.endswith('| Pending | Pending | Pending |')]
    if len(set(rows)) != 4 or len(rows) != 4:
        raise ValueError('expected four distinct exclusions')
    def pending():
        return dict(name='', decision='pending', date='', reference='')
    return dict(pin_sha256=hashlib.sha256(encoded).hexdigest(), admission='closed',
                charge_domain=dict(reuse='', enforcement='', test_reference=''),
                exclusions={row: dict(evidence='', exposure='', owner=pending(), reviewer=pending())
                            for row in rows})


def unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate worksheet field')
    return result


def check_review(data, template):
    # Shape and consistency only. Names and references are not authenticated.
    today = date.today()
    def comparison_text(value):
        # Variation selectors change presentation, not the review principal.
        # Preserve ordinary combining marks, including those used in names.
        text = ''.join(c for c in value if not (
            '\ufe00' <= c <= '\ufe0f' or '\U000e0100' <= c <= '\U000e01ef'))
        return unicodedata.normalize('NFKC', text).casefold()

    def identity(name):
        name = comparison_text(name)
        if any(unicodedata.category(c).startswith('C') for c in name):
            raise ValueError('control or format character in review identity')
        return ' '.join(name.split())

    def check_fields(value, expected):
        if isinstance(expected, dict):
            if not isinstance(value, dict) or value.keys() != expected.keys():
                raise ValueError('missing or unexpected review fields')
            for key, child in expected.items():
                check_fields(value[key], child)
        elif not isinstance(value, str):
            raise ValueError('incomplete review')
        else:
            # Check the visible text, without rewriting identifiers or URLs.
            text = comparison_text(value)
            visible = ''.join(c for c in text if not unicodedata.category(c).startswith('C'))
            if visible.strip() in ('pending', 'tbd') or not any(c.isalnum() for c in visible):
                raise ValueError('incomplete review')
    check_fields(data, template)
    if data['pin_sha256'] != template['pin_sha256'] or data['admission'] != 'closed':
        raise ValueError('review does not match closed candidate')
    if data['charge_domain']['reuse'] not in ('forbidden', 'supported'):
        raise ValueError('specify charge-domain reuse policy')
    identities = set()
    for row in data['exclusions'].values():
        for role in ('owner', 'reviewer'):
            decision = row[role]
            if decision['decision'] != 'accept':
                raise ValueError('not all exclusions accepted')
            reviewed = date.fromisoformat(decision['date'])
            if reviewed.isoformat() != decision['date']:
                raise ValueError('expected YYYY-MM-DD')
            if reviewed > today:
                raise ValueError('future review date')
        names = tuple(identity(row[r]['name']) for r in ('owner', 'reviewer'))
        if any(name in {'', 'pending', 'tbd', 'owner', 'reviewer', 'security reviewer', 'release owner',
                        'independent security reviewer'} for name in names):
            raise ValueError('name the people, not just their roles')
        if names[0] == names[1]:
            raise ValueError('independent reviewer required')
        identities.add(names)
    if len(identities) != 1:
        raise ValueError('inconsistent release owner or reviewer')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['selftest', 'prepare', 'check', 'template', 'review'])
    parser.add_argument('--efi', type=Path)
    parser.add_argument('--rootfs', type=Path, help='exact boot root image containing the worker and tools')
    parser.add_argument('--hardware', type=Path)
    parser.add_argument('--stage', choices=['operator', 'allowlist', 'untrusted'])
    parser.add_argument('--record', type=Path)
    parser.add_argument('--review', type=Path, help='separate, unsigned review worksheet')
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
    if args.record.resolve().is_relative_to(ROOT) or args.record.parent.resolve().is_relative_to(ROOT):
        raise ValueError('keep the scope record outside the checkout')
    data = record(args.efi, args.rootfs, args.hardware, args.stage)
    encoded = (json.dumps(data, sort_keys=True, indent=2) + '\n').encode()
    if args.action == 'prepare':
        with args.record.open('xb') as out:
            out.write(encoded)
    elif read_evidence(args.record, len(encoded)) != encoded:
        raise ValueError('candidate or inputs differ from scope pin')
    if args.action in ('template', 'review'):
        if not args.review or args.review.resolve().is_relative_to(ROOT):
            parser.error('provide --review outside the checkout')
        template = worksheet(encoded)
        if args.action == 'template':
            with args.review.open('x') as out:
                json.dump(template, out, indent=2)
                out.write('\n')
        else:
            # The worksheet references external evidence, not embedded logs.
            review = read_evidence(args.review, 1024 * 1024).decode('utf-8')
            check_review(json.loads(review, object_pairs_hook=unique_keys), template)
            print('Unsigned review fields consistent. Verify evidence and identities independently.')
    print('Scope identity only. Admission CLOSED. Separate approvals and evidence required.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        raise SystemExit(str(exc))
