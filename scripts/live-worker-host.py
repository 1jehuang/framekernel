"""One test exchange. Private Unix socket identifies the local harness, not a tenant."""
import json
import secrets
import socket
import struct
import sys
from pathlib import Path


def exchange(stream):
    if stream.readline(32) != b'RESTORED\n':
        raise ValueError('expected post-reap rebind readiness')
    ids = [2 + secrets.randbelow(2**31 - 2) for _ in range(4)]
    stream.write(struct.pack('!4I', *ids))
    stream.flush()
    for nonce in ids:
        expected = dict(type='result', id=nonce, output='    1\tframekernel-read-peer\n',
                        title=None, metadata=None, images=[], error=None)
        row = stream.readline(513)
        if len(row) > 512 or not row.endswith(b'\n') or json.loads(row) != expected:
            raise ValueError('restored worker challenge response mismatch')
    print('host verified restored worker RPC ids:', *ids, flush=True)


if __name__ == '__main__':
    path = Path(sys.argv[1])
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(1)
        listener.settimeout(240)
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(240)
            with conn.makefile('rwb') as stream:
                exchange(stream)
