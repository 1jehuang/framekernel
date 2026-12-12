"""One test exchange. Private Unix socket identifies the local harness, not a tenant."""
import json
import re
import secrets
import socket
import struct
import sys
from pathlib import Path


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError('duplicate worker response field')
    return fields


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
        if len(row) > 512 or not row.endswith(b'\n'):
            raise ValueError('invalid worker response framing')
        result = json.loads(row, object_pairs_hook=unique_fields)
        if result != expected or type(result['id']) is not int:
            raise ValueError('restored worker challenge response mismatch')
    print('host verified restored worker RPC ids:', *ids, flush=True)


def check_logs(host, serial):
    match = re.fullmatch(r'host verified restored worker RPC ids: (\d+ \d+ \d+ \d+)\n', host)
    if not match:
        raise ValueError('missing host receipt')
    rows = [r for r in serial.splitlines() if r.startswith(('REBIND-', 'LIVE-', 'RESTORED-LIMIT', '[memcg] memory.max reached:'))]
    first = re.fullmatch(r'LIVE-RPC controller=([1-9]\d*) id=1 ok', rows[0]) if rows else None
    if not first or rows[1:] != ['REBIND-REAP', 'REBIND-REFUSED-PIPES-INTACT', *(
        f'LIVE-RPC controller={first[1]} id={i} ok' for i in match[1].split()),
            '[memcg] memory.max reached: OOM kill (SIGKILL)',
            'RESTORED-LIMIT killed and reused 16 MiB', 'REBIND-PASS']:
        raise ValueError('guest lifecycle does not match independent host receipt')


if __name__ == '__main__' and sys.argv[1] == '--check':
    check_logs(Path(sys.argv[2]).read_text(), Path(sys.argv[3]).read_text(errors='replace'))
elif __name__ == '__main__':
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
