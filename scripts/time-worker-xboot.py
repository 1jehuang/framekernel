"""Timestamp serial arrival on one host clock, never across guest clock domains."""
import re
import subprocess
import sys
import time
from pathlib import Path

if __name__ == '__main__':
    ready = None
    with subprocess.Popen(sys.argv[2:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as guest:
        for line in guest.stdout:
            now = time.monotonic_ns()
            if line.rstrip() == b'WORKER-XBOOT-READY':
                ready = now
            if ready is not None and re.fullmatch(rb'LIVE-RPC controller=\d+ id=2 ok\s*', line):
                Path(sys.argv[1]).write_text(str(now - ready) + '\n')
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()
    sys.exit(guest.returncode)
