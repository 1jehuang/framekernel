"""Offline check of retained receiver inputs, not authentication of the guest or host."""
import hashlib
import sys
import tarfile
from pathlib import Path

from xboot_store import current


def digest(stream):
    h = hashlib.sha256()
    while chunk := stream.read(1 << 20):
        h.update(chunk)
    return h.hexdigest()


def check(run):
    expected = current(run / 'store/heads/workspace')
    if current(run / 'published.digest') != expected:
        raise ValueError('head differs from publication receipt')
    for p in (run / 'export.img', run / 'store/objects' / expected):
        with p.open('rb') as src:
            if digest(src) != expected:
                raise ValueError(f'{p.name}: snapshot digest mismatch')
    for boot in range(2, 6):
        path = run / f'rootfs{boot}.tar'
        try:
            check_archive(path, boot, expected)
            image = run / f'nvme{boot}.img'
            with path.open('rb') as src, image.open('rb') as disk:
                disk.seek(100 * 512)  # run-qemu-xboot.sh: bs=512 seek=100
                while chunk := src.read(1 << 20):
                    actual = disk.read(len(chunk))
                    if len(actual) != len(chunk):
                        raise ValueError(f'{image.name}: truncated {path.name} at LBA 100')
                    if actual != chunk:
                        raise ValueError(f'{image.name}: {path.name} mismatch at LBA 100')
        except (tarfile.TarError, OSError, EOFError) as exc:
            raise ValueError(f'{path.name}: {exc}') from exc
    return expected


def check_archive(path, boot, expected):
    seen = False
    with path.open('rb') as raw, tarfile.open(fileobj=raw, mode='r:') as archive:
        for member in archive:
            if member.name != 'xboot/in.img':
                # tarfs::join_path skips empty and dot components. Do not
                # let an alternate spelling hide a second receiver entry.
                parts = [p for p in member.name.split('/') if p not in ('', '.')]
                if parts == ['xboot'] and not member.isdir():
                    raise ValueError(f'boot {boot}: non-directory receiver ancestor')
                if parts == ['xboot', 'in.img']:
                    raise ValueError(f'boot {boot}: noncanonical receiver image path')
                continue
            # Match the regular-file flags accepted by guest tarfs.
            if seen or member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE):
                raise ValueError(f'boot {boot}: ambiguous receiver image')
            with archive.extractfile(member) as src:
                if digest(src) != expected:
                    raise ValueError(f'boot {boot}: wrong receiver bytes')
            seen = True
        # tarfile can treat EOF or a malformed later header as end-of-archive.
        # Require the two zero blocks written by the receiver's ustar producer.
        raw.seek(archive.offset)
        if raw.read(1024) != bytes(1024):
            raise ValueError(f'boot {boot}: invalid or truncated archive terminator')
    if not seen:
        raise ValueError(f'boot {boot}: missing receiver image')


if __name__ == '__main__':
    try:
        verified = check(Path(sys.argv[1]))
    except (ValueError, OSError) as exc:
        sys.exit(f'xboot: {exc}')
    print('xboot: receiver bytes verified:', verified)
