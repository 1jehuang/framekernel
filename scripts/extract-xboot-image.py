"""Decode exactly one complete snap_xboot serial export before publishing bytes."""
import re
import sys
from pathlib import Path


def extract(lines):
    data = bytearray()
    size = None
    ended = False
    for raw in lines:
        line = raw.removesuffix(b'\n').removesuffix(b'\r')
        if line.startswith(b'XBOOT-IMG'):
            header = re.fullmatch(rb'XBOOT-IMG n=([1-9][0-9]{0,7})', line)
            if size is not None or not header:
                raise ValueError('duplicate or malformed export header')
            size = int(header[1])
            if not 4096 < size <= 64 << 20:
                raise ValueError('export size outside fixture bounds')
        elif line == b'XBOOT-END':
            if ended or len(data) != size:
                raise ValueError('unexpected end of export')
            ended = True
        elif size is not None and not ended:
            expected = 2 * min(size - len(data), 2048)
            if len(line) != expected or not re.fullmatch(b'[0-9a-f]+', line):
                raise ValueError('invalid export payload line')
            data.extend(bytes.fromhex(line.decode('ascii')))
    if not ended:
        raise ValueError('missing export end')
    return data


if __name__ == '__main__':
    with Path(sys.argv[1]).open('rb') as source:
        image = extract(source)
    Path(sys.argv[2]).write_bytes(image)
