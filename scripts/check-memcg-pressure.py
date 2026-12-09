#!/usr/bin/env python3
"""Validate kernel-side peer service samples, not concurrent userspace service."""
import re
import sys

SAMPLE = re.compile(r'\[memcg-pressure\] request=(\d+) cpu=1 peer=(\d+) victim=(\d+) used=(\d+) end=(\d+) cycles=(\d+) bound=(\d+)', re.ASCII)
PASS = re.compile(r'\[memcg-peer\] PASS victim_tenant=(\d+) domain=(\d+) peer_tenant=(\d+) domain=(\d+) held_frames=1 unchanged_peer_kills=0', re.ASCII)


WEIGHTS = ('[memcg-weight] peer retained 800 at all three pressure samples',
           'MEMCG-WEIGHT victim retained 40 after reap',
           'MEMCG-PEER-WEIGHT new session default 100, configured 700 retained')


def check(lines, require_weights=False):
    step = last = phase = 0
    ids = None
    weights = []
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
        elif require_weights and any(tag in line for tag in ('[memcg-weight]', 'MEMCG-WEIGHT', 'MEMCG-PEER-WEIGHT')):
            if line not in WEIGHTS or line in weights or phase == 3:
                return False
            # The AP prints its summary after its third sample; console order
            # relative to the victim's OOM on the other CPU is not guaranteed.
            if (line == WEIGHTS[0] and step != 3 or
                    line != WEIGHTS[0] and phase != 2 or
                    line == WEIGHTS[2] and not all(w in weights for w in WEIGHTS[:2])):
                return False
            weights.append(line)
        elif '[memcg] memory.max reached: OOM kill' in line:
            if step != 3 or phase or line != '[memcg] memory.max reached: OOM kill (SIGKILL)':
                return False
            phase = 1
        elif 'MEMCG-LAUNCH-KILLED' in line:
            if phase != 1 or line != 'MEMCG-LAUNCH-KILLED quota held after memory.max=max: child status 0x9':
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
    return phase == 3 and (not require_weights or len(weights) == 3)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log')
    parser.add_argument('--require-weights', action='store_true')
    args = parser.parse_args()
    with open(args.log, errors='replace') as src:
        sys.exit(0 if check(src, args.require_weights) else 'invalid peer pressure evidence')
