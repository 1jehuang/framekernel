#!/usr/bin/env python3
"""Check trusted live-worker staging before launch, not an attestation of guest execution."""
import hashlib
from pathlib import Path
import re
import sys
import tarfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(chunk)
    return h.hexdigest()


def check(directory, efi, worker):
    for name, expected in [('esp/EFI/BOOT/BOOTX64.EFI', efi), ('root/bin/jcode', worker)]:
        require(re.fullmatch('[0-9a-f]{64}', expected), 'invalid SHA-256 for ' + name)
        path = directory / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size, name)
        with path.open('rb') as stream:
            require(digest(stream) == expected, 'changed staged ' + name)

    # The runner creates an uncompressed ustar. Do not follow links, accept
    # path aliases, or rely on getmember's last-match semantics.
    archive = directory / 'root.tar'
    with tarfile.open(archive, 'r:') as tar:
        seen = False
        for member in tar:
            parts = member.name.split('/')
            require(not any(p in ('', '.', '..') for p in parts), 'ambiguous archive path')
            require(member.isfile() or member.isdir(), 'unsupported archive member')
            if member.name == 'bin/jcode':
                require(not seen and member.isfile(), 'ambiguous worker member')
                seen = True
                with tar.extractfile(member) as stream:
                    require(digest(stream) == worker, 'worker archive mismatch')
        require(seen, 'missing worker member')

    with archive.open('rb') as source, (directory / 'nvme.img').open('rb') as disk:
        disk.seek(100 * 512)
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            require(disk.read(len(chunk)) == chunk, 'NVMe archive mismatch')
    print(f'live-worker inputs: EFI {efi}, worker {worker}, archive matches NVMe at LBA 100')


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: check-live-worker-inputs.py DIRECTORY EFI_SHA256 WORKER_SHA256')
    try:
        check(Path(sys.argv[1]), *sys.argv[2:])
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise SystemExit(f'live-worker inputs: {exc}') from exc
