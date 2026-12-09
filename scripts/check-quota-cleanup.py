"""Check cleanup witnesses in addition to (not instead of) the peer RPC gate."""
import re
import sys
from pathlib import Path


def accepted(log):
    rows = [r for r in log.splitlines() if r.startswith((b'PEER-LIMIT edge=1', b'quota ', b'PEER-PASS'))]
    if len(rows) != 6:
        return False
    m = re.fullmatch(rb'PEER-LIMIT edge=1 pid=[1-9][0-9]* bytes=([1-9][0-9]{0,18}) free_blocks=0 denied=ENOSPC', rows[0])
    if not m:
        return False
    blocks, remainder = divmod(int(m[1]), 4096)
    n = str(blocks).encode()
    return remainder == 0 and rows[1:] == [
        b'quota release: restored ' + n + b' blocks of 4096 bytes',
        b'quota reuse: second file reached limit; closed-file unlink restored ' + n + b' blocks',
        b'quota orphan: last independent close restored ' + n + b' blocks',
        b'quota orphan: same-name replacement spent the refund only after last close',
        b'PEER-PASS',
    ]


if __name__ == '__main__' and not accepted(Path(sys.argv[1]).read_bytes()):
    sys.exit('missing, misordered or inconsistent quota cleanup receipt')
