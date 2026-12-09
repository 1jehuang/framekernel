"""Check fresh-boot continuation independently of QEMU exit status."""
import re
import sys
from pathlib import Path


def events(path):
    with path.open('rb') as log:
        return [line.rstrip().decode('ascii') for line in log
                if line.startswith((b'LIVE-', b'WORKER-XBOOT-', b'XBOOT-LOCAL-IMPORT'))]


def accepted(run):
    producer = '\n'.join(events(run / 'producer.log'))
    source = re.fullmatch(r'LIVE-RPC controller=([1-9]\d*) id=1 ok\n'
                          r'LIVE-FREEZE controller=\1 snapshot=[1-9]\d*\n'
                          r'LIVE-REAP original=([1-9]\d*)\n'
                          r'XBOOT-LOCAL-IMPORT handle=[1-9]\d* errno=0', producer)
    if not source:
        return False
    restored = '\n'.join(events(run / 'receiver.log'))
    return bool(re.fullmatch(r'LIVE-FREEZE controller=([1-9]\d*) snapshot=0\n'
                             r'LIVE-RPC controller=\1 id=2 ok\n'
                             rf'LIVE-RESTORED worker={source[2]} original={source[2]}\n'
                             r'WORKER-XBOOT-PASS', restored)
                and all(events(run / f'{tag}.log') == ['WORKER-XBOOT-REJECTED']
                        for tag in ('wrongkey', 'runtime', 'peer', 'stale_base')))


if __name__ == '__main__' and not accepted(Path(sys.argv[1])):
    sys.exit('missing or inconsistent worker cross-boot transcript')
