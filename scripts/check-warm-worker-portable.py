"""Check same-boot export/import success, not merely completion of the probe."""
import re
import sys
from pathlib import Path


def accepted(text):
    events = [line for line in text.splitlines() if line.startswith(
        ('LIVE-', 'PORTABLE-'))]
    if len(events) != 10:
        return False
    rpc = re.fullmatch(r'LIVE-RPC controller=([1-9]\d*) id=1 ok', events[0])
    if not rpc:
        return False
    matches = [re.fullmatch(pattern, line) for pattern, line in zip((
        rf'LIVE-FREEZE controller={rpc[1]} snapshot=([1-9][0-9]*)',
        r'LIVE-REAP original=([1-9]\d*)',
        r'PORTABLE-EXPORT sealed_bytes=([1-9][0-9]{0,8})',
        r'PORTABLE-IMPORT handle=([1-9][0-9]*) errno=0',
        r'PORTABLE-DROP source=([1-9]\d*) thaw_handle=([1-9]\d*)',
        r'LIVE-FREEZE controller=([1-9]\d*) snapshot=0',
        r'LIVE-RPC controller=([1-9]\d*) id=2 ok',
        r'LIVE-RESTORED worker=[1-9]\d* original=([1-9]\d*)',
        r'PORTABLE-PASS',
    ), events[1:])]
    return (all(matches) and int(matches[2][1]) <= 256 << 20
            and matches[0][1] != matches[3][1]
            and matches[4].groups() == (matches[0][1], matches[3][1])
            and matches[5][1] == matches[6][1] and matches[1][1] == matches[7][1])


if __name__ == '__main__':
    if not accepted(Path(sys.argv[1]).read_text(errors='replace')):
        sys.exit('No complete successful warmed-worker export/import transcript')
    print('Warmed-worker same-boot imported thaw and exact RPC 2 transcript verified')
