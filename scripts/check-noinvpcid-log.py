#!/usr/bin/env python3
"""Require the selected INVPCID configuration and one completed recycle probe."""
import argparse
import re
import sys
from pathlib import Path


def passed(log, *, invpcid=False):
    lines = log.splitlines()
    if any(line.startswith(b'[rust-kernel] PANIC:') for line in lines):
        return False
    caps = [s for s in lines if s.startswith(b'[rust-kernel] PCID:')]
    probes = [s for s in lines if s.startswith(b'[rust-kernel] pcid-recycle')]
    if len(caps) != 1 or len(probes) != 1 or lines.index(caps[0]) >= lines.index(probes[0]):
        return False
    match = re.fullmatch(rb"\[rust-kernel\] pcid-recycle ok: ([1-9][0-9]?) reissued PCIDs read only their new owner's frame \(([1-9][0-9]?) tries\)", probes[0])
    cap = re.fullmatch(rb'\[rust-kernel\] PCID: on \(per-root NOFLUSH CR3 switches\) \(cpuid\.1:ecx\.pcid=1 invpcid=([01]) cr3\[11:0\]=0x(?:0|[1-9a-f][0-9a-f]{0,2})\)', caps[0])
    if not match or not cap or (cap[1] == b'1') != invpcid:
        return False
    reused, tries = map(int, match.groups())
    # pcid_recycle_probe exits only at eight reissues or 64 attempts.
    return 1 <= reused <= min(8, tries) and tries <= 64 and (reused == 8 or tries == 64)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log', type=Path)
    parser.add_argument('--with-invpcid', action='store_true', help='require INVPCID present (default: absent)')
    args = parser.parse_args()
    if not passed(args.log.read_bytes(), invpcid=args.with_invpcid):
        sys.exit('missing or inconsistent guest PCID evidence for requested configuration')
