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


# Golden results from the pinned exec-worker binary. Match parsed fields, not
# JSON whitespace or key order. No commands are supplied by the host.
TOOLS = Path(__file__).with_name('live-worker-tools.json').read_text(encoding='utf-8')


def exchange(stream):
    if stream.readline(32) != b'RESTORED\n':
        raise ValueError('expected post-reap rebind readiness')
    ids = []
    for _ in range(16):
        nonce = 2 + secrets.randbelow(2**31 - 2)
        if nonce not in ids:
            ids.append(nonce)
            if len(ids) == 4:
                break
    else:
        raise ValueError('could not draw distinct worker challenges')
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
    expected_tools = json.loads(TOOLS.replace('@NONCE@', str(ids[0])), object_pairs_hook=unique_fields)
    if len(expected_tools) != 7:
        raise ValueError('incomplete tool fixture')
    for index, expected in enumerate(expected_tools):
        row = stream.readline(8192)
        if len(row) >= 8192 or not row.endswith(b'\n'):
            raise ValueError('invalid tool result framing')
        result = json.loads(row, object_pairs_hook=unique_fields)
        if (result != expected or type(result['id']) is not int or
                result['id'] != 2**31 + index or result['error'] is not None):
            raise ValueError(f'restored worker tool result mismatch at index {index}')
    pending = {2**31 + 16 + i: f'    1\tbatch-{i}-end\n' for i in range(16)}
    while pending:
        row = stream.readline(513)
        if len(row) > 512 or not row.endswith(b'\n'):
            raise ValueError('invalid batch result framing')
        result = json.loads(row, object_pairs_hook=unique_fields)
        rid = result.get('id') if isinstance(result, dict) else None
        if type(rid) is not int or rid not in pending or result != dict(
                type='result', id=rid, output=pending[rid], title=None, metadata=None, images=[], error=None):
            raise ValueError('unexpected or misrouted batch result')
        del pending[rid]
    timeout_id = 2147483683
    hooks = {timeout_id: '', 2147483681: 'cancel-followup-ok\n', 2147483682: 'independent-peer-ok\n'}
    while hooks:
        timed_out = timeout_id in hooks
        row = stream.readline(1024)
        if len(row) >= 1024 or not row.endswith(b'\n'):
            raise ValueError('missing hook result')
        reply = json.loads(row, object_pairs_hook=unique_fields)
        rid = reply.get('id') if isinstance(reply, dict) else None
        if (type(rid) is not int or rid not in hooks or
                (timed_out and rid != timeout_id) or
                reply != dict(type='hook_result', id=rid, outcome=dict(
                    exit_code=124 if timed_out else 0, stdout=hooks[rid], stderr='hook timed out after 1500ms' if timed_out else '', timed_out=timed_out))
                or type(reply['outcome']['exit_code']) is not int
                or reply['outcome']['timed_out'] is not timed_out):
            raise ValueError('invalid or out-of-order hook result')
        del hooks[rid]
    if stream.read(1):
        raise ValueError('unexpected extra worker response')
    print('host verified 16 batch reads, cancel follow-up and overlapping peer', flush=True)
    print('host verified restored tools: write edit read apply_patch agentgrep bash with stdio MCP and Python Git Node', flush=True)
    print('host verified restored worker RPC ids:', *ids, flush=True)


def check_logs(host, serial):
    match = re.fullmatch(r'host verified 16 batch reads, cancel follow-up and overlapping peer\nhost verified restored tools: write edit read apply_patch agentgrep bash with stdio MCP and Python Git Node\nhost verified restored worker RPC ids: (\d+ \d+ \d+ \d+)\n', host)
    if not match:
        raise ValueError('missing host receipt')
    ids = match[1].split()
    if len(set(ids)) != 4 or any(not i.isascii() or not 2 <= int(i) < 2**31
                                 or str(int(i)) != i for i in ids):
        raise ValueError('invalid worker challenge IDs')
    rows = [r for r in serial.splitlines() if r.startswith(('REBIND-', 'LIVE-', 'RESTORED-LIMIT', '[memcg] memory.max reached:'))]
    first = re.fullmatch(r'LIVE-RPC controller=([1-9]\d*) id=1 ok', rows[0]) if rows else None
    if not first or rows[1:] != ['REBIND-REAP', 'REBIND-SCM-STALE-REFUSED', 'REBIND-REFUSED-PIPES-INTACT', *(
        f'LIVE-RPC controller={first[1]} id={i} ok' for i in ids),
            'LIVE-TIMEOUT hook and child gone, peer alive',
            'LIVE-CANCEL hook and child gone, peer completed', '[memcg] memory.max reached: OOM kill (SIGKILL)',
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
