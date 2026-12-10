#!/usr/bin/env python3
"""Opt-in 1 GiB trusted local store check. Not a service or host-loss benchmark."""
import hashlib
from pathlib import Path
import random
import tempfile

import xboot_store as store


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(directory):
    root, source, dest = (directory / name for name in ('store', 'source', 'restored'))
    rng, expected = random.Random(1024), hashlib.sha256()
    with source.open('xb') as out:
        for _ in range(1024):
            chunk = rng.randbytes(1 << 20)
            require(out.write(chunk) == len(chunk), 'short fixture write')
            expected.update(chunk)
    store.publish(root, 'peer', b'unchanged peer')
    with source.open('rb') as src:
        pinned = store.publish_stream(root, 'ws', src)
    require(pinned == expected.hexdigest(), 'publication digest mismatch')
    source.unlink()
    store.publish(root, 'ws', b'new head', pinned)
    store.restore_digest(root, pinned, dest)
    with dest.open('rb') as restored:
        require(dest.stat().st_size == 1 << 30 and hashlib.file_digest(restored, 'sha256').hexdigest() == pinned,
                'restored size or digest mismatch')
    original = b'keep prior destination'
    dest.write_bytes(original)
    with store.object_path(root, pinned).open('r+b') as obj:
        obj.seek(-1, 2)
        last = obj.read(1)
        obj.seek(-1, 2)
        obj.write(bytes([last[0] ^ 1]))
    try:
        store.restore_digest(root, pinned, dest)
    except ValueError as error:
        if str(error) != 'snapshot object digest mismatch':
            raise
    else:
        raise RuntimeError('corrupt pinned object accepted')
    require(dest.read_bytes() == original, 'refusal changed destination')
    require(store.read(root, 'ws') == b'new head' and store.read(root, 'peer') == b'unchanged peer',
            'current workspace or peer changed')
    print(f'PASS: local 1 GiB pinned restore {pinned}; corrupt final byte refused, destination and peer preserved')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as scratch:
        run(Path(scratch))
