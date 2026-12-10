"""Check fresh-boot continuation independently of QEMU exit status."""
import re
import sys
from pathlib import Path


def events(path):
    with path.open('rb') as log:
        return [line.removesuffix(b'\n').removesuffix(b'\r').decode('ascii') for line in log
                if line.startswith((b'LIVE-', b'WORKER-XBOOT-', b'XBOOT-LOCAL-IMPORT', b'XBOOT-IMPORT'))]


def accepted(run, scale=False):
    producer = '\n'.join(events(run / 'producer.log'))
    source = re.fullmatch(r'LIVE-RPC controller=([1-9]\d*) id=1 ok\n'
                          r'LIVE-FREEZE controller=\1 snapshot=[1-9]\d*\n'
                          r'LIVE-REAP original=([1-9]\d*)\n'
                          r'XBOOT-LOCAL-IMPORT handle=[1-9]\d* errno=0', producer)
    if not source:
        return False
    restored = '\n'.join(events(run / 'receiver.log'))
    ready = 'WORKER-XBOOT-READY\n' if scale else ''
    verified = 'WORKER-XBOOT-BYTES preseeded=1072693248 snapshot=1048576\n' if scale else ''
    if scale:
        samples = []
        for name in ('base_fetch_ns', 'staging_ns'):
            path = run / name
            sample = path.read_text() if path.is_file() else ''
            if not re.fullmatch(r'[1-9][0-9]{0,18}\n', sample):
                return False
            samples.append(int(sample))
        if samples[0] >= samples[1]:  # staging includes extraction and disk preparation
            return False
        path = run / 'elapsed_ns'
        elapsed = path.read_text() if path.is_file() else ''
        if not re.fullmatch(r'[1-9][0-9]{0,11}\n', elapsed):
            return False
        if int(elapsed) > 120_000_000_000:
            return False
    transcript = (ready + r'XBOOT-IMPORT handle=[1-9]\d* errno=0\n'
                  r'LIVE-FREEZE controller=([1-9]\d*) snapshot=0\n'
                  + verified + r'LIVE-RPC controller=\1 id=2 ok\n'
                  rf'LIVE-RESTORED worker={source[2]} original={source[2]}\n'
                  r'WORKER-XBOOT-PASS')
    rejection = ready.splitlines() + ['XBOOT-IMPORT handle=-1 errno=22', 'WORKER-XBOOT-REJECTED']
    if not re.fullmatch(transcript, restored):
        return False
    seen = set()
    for tag in ('wrongkey', 'runtime', 'peer', 'stale_base'):
        path = run / f'{tag}.log'
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if identity in seen or events(path) != rejection:
            return False
        seen.add(identity)
    return True


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('run', type=Path)
    parser.add_argument('scale', nargs='?', choices=('0', '1'), default='0')
    args = parser.parse_args()
    try:
        valid = accepted(args.run, args.scale == '1')
    except (OSError, UnicodeError) as exc:
        sys.exit(f'unreadable worker cross-boot evidence: {exc}')
    if not valid:
        sys.exit('missing or inconsistent worker cross-boot transcript')
