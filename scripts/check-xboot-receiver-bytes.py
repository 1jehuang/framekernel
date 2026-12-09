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
        seen = False
        with tarfile.open(run / f'rootfs{boot}.tar', 'r|') as archive:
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
                if seen or not member.isfile():
                    raise ValueError(f'boot {boot}: ambiguous receiver image')
                with archive.extractfile(member) as src:
                    if digest(src) != expected:
                        raise ValueError(f'boot {boot}: wrong receiver bytes')
                seen = True
        if not seen:
            raise ValueError(f'boot {boot}: missing receiver image')
    return expected


if __name__ == '__main__':
    print('xboot: receiver bytes verified:', check(Path(sys.argv[1])))
