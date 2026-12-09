"""Check AP register records for the fixed four-vCPU QEMU topology (BSP 0)."""
import sys
from pathlib import Path


def passed(serial, bits):
    if bits not in range(4):
        return False
    prefix = b'AP access readback:'
    lines = serial.splitlines()
    rows = [line for line in lines if line.startswith(prefix)]
    expected = [f'AP access readback: apic={cpu} bits={bits}'.encode() for cpu in (1, 2, 3)]
    probe = b'[rust-kernel] P0 usercopy regression:'
    policy = b'on, stray user read faulted' if bits & 2 else b'unsupported'
    verdict = probe + b' RO/supervisor rejection + RW copy + cross-page EFAULT passed; smap=' + policy
    records = [line for line in lines if line.startswith((prefix, probe))]
    return sorted(rows) == expected and records == rows + [verdict]


if __name__ == '__main__':
    if not passed(Path(sys.argv[1]).read_bytes(), int(sys.argv[2])):
        sys.exit('missing, conflicting or unexpected four-vCPU AP access readback')
