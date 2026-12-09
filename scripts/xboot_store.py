"""Trusted local Linux filesystem snapshot store, not a remote or authenticated API.

The parent of root must already exist durably. Requires working fsync, flock,
hard links and atomic rename. Treat the store and its writers as trusted. CAS
objects and interrupted staging files are retained (no online GC). Digest checks
address storage integrity, not provenance. The guest still checks the seal.
"""
import argparse
import fcntl
import hashlib
import os
import re
import tempfile
from pathlib import Path


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stage_with(directory, write):
    f = tempfile.NamedTemporaryFile(dir=directory, prefix='.stage-', delete=False)
    path = Path(f.name)
    try:
        with f:
            write(f)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


def stage(directory, data):
    return stage_with(directory, lambda f: f.write(data))


def headpath(root, workspace):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,95}', workspace):
        raise ValueError('invalid workspace name')
    return root / 'heads' / workspace


def current(head):
    # A head is a hex SHA-256 and newline. One extra byte distinguishes
    # an exact head from a valid prefix followed by arbitrary garbage.
    with head.open('rb') as stream:
        text = stream.read(66)
    if not re.fullmatch(b'[0-9a-f]{64}\n', text):
        raise ValueError('malformed workspace head')
    return text[:-1].decode('ascii')


def verified(root, digest):
    data = (root / 'objects' / digest).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('snapshot object digest mismatch')
    return data


def read(root, workspace):
    return verified(root, current(headpath(root, workspace)))


def restore_file(root, workspace, destination):
    """Replace the receiver's file only after verifying and syncing its contents."""
    digest = current(headpath(root, workspace))

    def copy_verified(staged):
        h = hashlib.sha256()
        with (root / 'objects' / digest).open('rb') as source:
            while chunk := source.read(1 << 20):
                h.update(chunk)
                staged.write(chunk)
        if h.hexdigest() != digest:
            raise ValueError('snapshot object digest mismatch')

    tmp = stage_with(destination.parent, copy_verified)
    try:
        os.replace(tmp, destination)
        syncdir(destination.parent)
    finally:
        tmp.unlink(missing_ok=True)


def publish(root, workspace, data, expected=None, checkpoint=lambda point: None):
    head = headpath(root, workspace)
    objects = root / 'objects'
    digest = hashlib.sha256(data).hexdigest()
    root.mkdir(mode=0o700, exist_ok=True)
    syncdir(root.parent)
    with (root / 'writer.lock').open('ab') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        for directory in (objects, head.parent):
            directory.mkdir(mode=0o700, exist_ok=True)
        syncdir(root)
        try:
            old = current(head)
        except FileNotFoundError:
            old = None
        if old != digest and old != expected:
            raise ValueError('workspace head changed')
        obj = objects / digest
        if obj.exists():
            verified(root, digest)
        else:
            tmp = stage(objects, data)
            try:
                os.link(tmp, obj)  # Never overwrite an existing digest.
            finally:
                tmp.unlink()
        syncdir(objects)
        if old != digest:
            tmp = stage(head.parent, (digest + '\n').encode('ascii'))
            try:
                checkpoint('before-replace')
                os.replace(tmp, head)
                checkpoint('after-replace')
            finally:
                tmp.unlink(missing_ok=True)
        syncdir(head.parent)  # Also on retry after an ambiguous completion.
        return digest


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['publish', 'read'])
    parser.add_argument('root', type=Path)
    parser.add_argument('workspace')
    parser.add_argument('file', type=Path)
    parser.add_argument('--expected', help='previous head digest (default: no head)')
    args = parser.parse_args()
    if args.action == 'publish':
        print(publish(args.root, args.workspace, args.file.read_bytes(), args.expected))
    else:
        restore_file(args.root, args.workspace, args.file)
