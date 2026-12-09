"""Validate the guest fixture transcript, not the authenticity of its console."""
import re
import sys


def check(lines):
    events = (line.rstrip('\r\n') for line in lines if line.startswith('LIVE-'))

    def take(pattern):
        line = next(events, '')
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f'expected {pattern}, got {line!r}')
        return match.groups()

    pid = r'([1-9][0-9]*)'
    controller, = take(rf'LIVE-RPC controller={pid} id=1 ok')
    take(rf'LIVE-FREEZE controller={controller} snapshot={pid}')
    original, = take(rf'LIVE-REAP original={pid}')
    # Guest PIDs can be virtualized across thaw. Distinguish the worker by
    # successful original reap before the restored controller sends request 2.
    thawed, = take(rf'LIVE-FREEZE controller={pid} snapshot=0')
    take(rf'LIVE-RPC controller={thawed} id=2 ok')
    take(rf'LIVE-RESTORED worker={pid} original={original}')
    take(rf'LIVE-WORKER-PASS original={original} restored_controller={pid}')
    if next(events, None) is not None:
        raise ValueError('extra live-worker records')


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf8', errors='replace') as serial:
        check(serial)
    print('Live-worker thaw: original reaped, restored RPC 2 verified')
