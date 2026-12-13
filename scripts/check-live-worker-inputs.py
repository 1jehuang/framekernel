#!/usr/bin/env python3
"""Check trusted live-worker staging before launch, not an attestation of guest execution."""
import argparse
import hashlib
from pathlib import Path
import re
import tarfile


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(stream):
    h = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        h.update(chunk)
    return h.hexdigest()


def check(directory, efi, worker, xboot_media=None):
    media = directory if xboot_media is None else xboot_media
    disk_path = media / ('nvme.img' if xboot_media is None else 'disk')
    for base, name, expected in [(directory, 'esp/EFI/BOOT/BOOTX64.EFI', efi),
                                 (media, 'root/bin/jcode', worker)]:
        require(re.fullmatch('[0-9a-f]{64}', expected), 'invalid SHA-256 for ' + name)
        path = base / name
        require(path.is_file() and not path.is_symlink() and path.stat().st_size, name)
        with path.open('rb') as stream:
            require(digest(stream) == expected, 'changed staged ' + name)

    # The runner creates an uncompressed ustar. Do not follow links, accept
    # path aliases, or rely on getmember's last-match semantics.
    archive = media / 'root.tar'
    for path in (archive, disk_path):
        require(path.is_file() and not path.is_symlink(), str(path))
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

    archive_hash = hashlib.sha256()
    with archive.open('rb') as source, disk_path.open('rb') as disk:
        disk.seek(100 * 512)
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            require(disk.read(len(chunk)) == chunk, 'NVMe archive mismatch')
            archive_hash.update(chunk)
    print(f'live-worker archive: {archive_hash.hexdigest()}')
    print(f'live-worker inputs: EFI {efi}, worker {worker}, archive matches NVMe at LBA 100')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('efi')
    parser.add_argument('worker')
    parser.add_argument('--xboot-media', type=Path)
    try:
        check(**vars(parser.parse_args()))
    except (OSError, ValueError, tarfile.TarError) as exc:
        raise SystemExit(f'live-worker inputs: {exc}') from exc
