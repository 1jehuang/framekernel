"""Validate the serial receipt; the caller separately checks the QEMU exit code."""
import re
import sys
from pathlib import Path


def check(serial):
    lines = [line for line in serial.splitlines() if b'EXIT-QUOTA-PASS' in line]
    if len(lines) != 1 or b'QUOTA-FAIL' in serial:
        raise ValueError('expected one quota success and no fixture failure')
    match = re.fullmatch(rb'EXIT-QUOTA-PASS child=([0-9]+)->([0-9]+) parent-before/live/reaped=([0-9]+)/([0-9]+)/([0-9]+) after-parent-unlink=([0-9]+)', lines[0])
    if not match:
        raise ValueError('malformed workspace quota receipt')
    base, *samples = map(int, match.groups())
    if not 8 <= base < 2**64 or samples != [base-7, base-2, base-2, base-2, base]:
        raise ValueError('inconsistent child or parent free-block counts')
    return lines[0].decode('ascii')


if __name__ == '__main__':
    try:
        print(check(Path(sys.argv[1]).read_bytes()))
    except ValueError as exc:
        sys.exit(str(exc))
