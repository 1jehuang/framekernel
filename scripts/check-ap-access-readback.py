"""Check AP register records for the fixed four-vCPU QEMU topology (BSP 0)."""
import sys
from pathlib import Path


def passed(serial, bits):
    prefix = b'AP access readback:'
    rows = [line for line in serial.splitlines() if line.startswith(prefix)]
    expected = [f'AP access readback: apic={cpu} bits={bits}'.encode() for cpu in (1, 2, 3)]
    return sorted(rows) == expected


if __name__ == '__main__':
    if not passed(Path(sys.argv[1]).read_bytes(), int(sys.argv[2])):
        sys.exit('missing, conflicting or unexpected four-vCPU AP access readback')
