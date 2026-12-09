"""Timestamp serial arrival on one host clock, never across guest clock domains."""
import re
import subprocess
import sys
import time
from pathlib import Path

if __name__ == '__main__':
    ready = None
    elapsed = None
    invalid = False
    with subprocess.Popen(sys.argv[2:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as guest:
        for line in guest.stdout:
            now = time.monotonic_ns()
            if line.rstrip() == b'WORKER-XBOOT-READY':
                if ready is not None:
                    invalid = True
                else:
                    ready = now
            if re.fullmatch(rb'LIVE-RPC controller=\d+ id=2 ok\s*', line):
                if ready is None or elapsed is not None:
                    invalid = True
                else:
                    elapsed = now - ready
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    if guest.returncode != 33:
        sys.exit(guest.returncode or 'missing QEMU success exit 33')
    if invalid or elapsed is None:
        sys.exit('ambiguous or out-of-order worker recovery timing markers')
    # A run directory is private and fresh. Never overwrite an earlier receipt.
    with Path(sys.argv[1]).open('x') as receipt:
        receipt.write(str(elapsed) + '\n')
    sys.exit(guest.returncode)
