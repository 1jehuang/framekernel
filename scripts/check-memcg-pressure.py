#!/usr/bin/env python3
"""Validate kernel-side peer service samples, not concurrent userspace service."""
import re
import sys

SAMPLE = re.compile(r'\[memcg-pressure\] request=(\d+) cpu=1 peer=(\d+) victim=(\d+) used=(\d+) end=(\d+) cycles=(\d+) bound=(\d+)', re.ASCII)
PASS = re.compile(r'\[memcg-peer\] PASS victim_tenant=(\d+) domain=(\d+) peer_tenant=(\d+) domain=(\d+) held_frames=1 unchanged_peer_kills=0', re.ASCII)


def check(lines):
    step = last = phase = 0
    ids = None
    for line in lines:
        line = line.rstrip('\r\n')
        if '[memcg-pressure]' in line:
            match = SAMPLE.fullmatch(line)
            if not match:
                return False
            n, peer, victim, used, end, cycles, hz = map(int, match.groups())
            if (phase or n != step + 1 or n > 3 or peer == victim or
                    used < n * 4096 or not last < used <= end <= 16384 or cycles >= hz or
                    (ids is not None and ids != (peer, victim, hz))):
                return False
            step, last, ids = n, end, (peer, victim, hz)
        elif '[memcg] memory.max reached: OOM kill' in line:
            if step != 3 or phase:
                return False
            phase = 1
        elif 'MEMCG-LAUNCH-KILLED' in line:
            if phase != 1:
                return False
            phase = 2
        elif '[memcg-peer] PASS' in line:
            match = PASS.fullmatch(line)
            if phase != 2 or not match:
                return False
            vt, victim, pt, peer = map(int, match.groups())
            if vt == pt or (peer, victim) != ids[:2]:
                return False
            phase = 3
    return phase == 3


if __name__ == '__main__':
    with open(sys.argv[1], errors='replace') as src:
        sys.exit(0 if check(src) else 'invalid peer pressure evidence')
