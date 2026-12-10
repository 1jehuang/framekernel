"""Check only the four-vCPU guest's final AP Ring 3 result."""
from pathlib import Path
import sys

PREFIX = b'[rust-kernel] P0.5 AP Ring 3:'
PASS = PREFIX + b' gate open, 3/3 APs armed, user ELF exited 42 on 3/3 APs (9 syscalls, 0 on wrong CPU)'


def passed(serial):
    return [line for line in serial.splitlines() if PREFIX in line] == [PASS]


if __name__ == '__main__' and not passed(Path(sys.argv[1]).read_bytes()):
    sys.exit('FAIL: expected exactly one successful four-vCPU AP Ring 3 result')
