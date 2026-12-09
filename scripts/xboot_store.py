"""Trusted local Linux filesystem snapshot store, not a remote or authenticated API.

The parent of root must already exist durably. Requires working fsync, flock,
hard links and atomic rename. Treat the store and its writers as trusted. CAS
objects and interrupted staging files are retained (no online GC). Digest checks
address storage integrity, not provenance. The guest still checks the seal.
"""
import argparse
import fcntl
import hashlib
import io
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
    def write_record(f):
        if f.write(data) != len(data):
            raise OSError('short workspace head write')
    return stage_with(directory, write_record)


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


def object_path(root, digest):
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('invalid expected digest')
    return root / 'objects' / digest


def verified(root, digest):
    with object_path(root, digest).open('rb') as source, io.BytesIO() as data:
        if stream_digest(source, data) != digest:
            raise ValueError('snapshot object digest mismatch')
        return data.getvalue()


def read(root, workspace):
    return verified(root, current(headpath(root, workspace)))


CHUNK_SIZE = 1 << 20


def stream_digest(source, staged=None):
    h = hashlib.sha256()
    while True:
        chunk = source.read(CHUNK_SIZE)
        if chunk is None:  # Raw nonblocking streams return None on would-block.
            raise BlockingIOError('snapshot source not ready')
        if not chunk:
            break
        if staged is not None and staged.write(chunk) != len(chunk):
            raise OSError('short snapshot write')
        h.update(chunk)
    return h.hexdigest()


def restore_file(root, workspace, destination):
    """Replace the receiver's file only after verifying and syncing its contents."""
    restore_digest(root, current(headpath(root, workspace)), destination)


def restore_digest(root, digest, destination):
    """Fetch only the pinned object, never a newer workspace head."""
    obj = object_path(root, digest)

    def copy_verified(staged):
        with obj.open('rb') as source:
            actual = stream_digest(source, staged)
        if actual != digest:
            raise ValueError('snapshot object digest mismatch')

    tmp = stage_with(destination.parent, copy_verified)
    try:
        os.replace(tmp, destination)
        syncdir(destination.parent)
    finally:
        tmp.unlink(missing_ok=True)


def publish(root, workspace, data, expected=None, checkpoint=lambda point: None):
    return publish_stream(root, workspace, io.BytesIO(data), expected, checkpoint)


def publish_stream(root, workspace, source, expected=None, checkpoint=lambda point: None):
    if expected is not None and not re.fullmatch(r'[0-9a-f]{64}', expected):
        raise ValueError('invalid expected head digest')
    head = headpath(root, workspace)
    objects = root / 'objects'
    digest = None

    def copy(staged):
        nonlocal digest
        digest = stream_digest(source, staged)

    root.mkdir(mode=0o700, exist_ok=True)
    syncdir(root.parent)
    # Same workspace always serializes. A fixed number of locks bounds both
    # lock files and simultaneous staging, even with many workspace names.
    shard = hashlib.sha256(workspace.encode('ascii')).digest()[0] % 16
    with (root / 'writer.lock').open('ab') as legacy, (root / f'writer-{shard:02x}.lock').open('ab') as lock:
        # Existing clients use LOCK_EX on this file and must still exclude us.
        fcntl.flock(legacy, fcntl.LOCK_SH)
        fcntl.flock(lock, fcntl.LOCK_EX)
        for directory in (objects, head.parent):
            directory.mkdir(mode=0o700, exist_ok=True)
        syncdir(root)
        try:
            old = current(head)
        except FileNotFoundError:
            old = None
        tmp = stage_with(objects, copy)
        try:
            if old != digest and old != expected:
                raise ValueError('workspace head changed')
            obj = objects / digest
            try:
                os.link(tmp, obj)  # Never overwrite an existing digest.
            except FileExistsError:
                with obj.open('rb') as existing:
                    if stream_digest(existing) != digest:
                        raise ValueError('snapshot object digest mismatch')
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
    parser.add_argument('action', choices=['publish', 'read', 'read-digest'])
    parser.add_argument('root', type=Path)
    parser.add_argument('workspace')
    parser.add_argument('file', type=Path)
    parser.add_argument('--expected', '--expected-head', help='previous head digest (default: no head)')
    args = parser.parse_args()
    if args.action != 'publish' and args.expected is not None:
        parser.error('--expected applies only to publish; use read-digest for a pinned restore')
    if args.action == 'publish':
        with args.file.open('rb') as source:
            print(publish_stream(args.root, args.workspace, source, args.expected))
    elif args.action == 'read-digest':
        restore_digest(args.root, args.workspace, args.file)
    else:
        restore_file(args.root, args.workspace, args.file)
