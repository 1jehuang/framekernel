#!/usr/bin/env python3
"""Require one observed fallback configuration and one completed recycle probe."""
import re
import sys
from pathlib import Path


def passed(log):
    lines = log.splitlines()
    caps = [s for s in lines if s.startswith(b'[rust-kernel] PCID:')]
    probes = [s for s in lines if s.startswith(b'[rust-kernel] pcid-recycle')]
    if len(caps) != 1 or len(probes) != 1 or lines.index(caps[0]) >= lines.index(probes[0]):
        return False
    match = re.fullmatch(rb"\[rust-kernel\] pcid-recycle ok: ([1-9][0-9]?) reissued PCIDs read only their new owner's frame \(([1-9][0-9]?) tries\)", probes[0])
    if not match or not re.fullmatch(rb'\[rust-kernel\] PCID: on \(per-root NOFLUSH CR3 switches\) \(cpuid\.1:ecx\.pcid=1 invpcid=0 cr3\[11:0\]=0x(?:0|[1-9a-f][0-9a-f]{0,2})\)', caps[0]):
        return False
    reused, tries = map(int, match.groups())
    # pcid_recycle_probe exits only at eight reissues or 64 attempts.
    return 1 <= reused <= min(8, tries) and tries <= 64 and (reused == 8 or tries == 64)


if __name__ == '__main__' and not passed(Path(sys.argv[1]).read_bytes()):
    sys.exit('missing or inconsistent guest PCID fallback evidence')
