#!/usr/bin/env python3
"""Validate kernel-side peer service samples, not concurrent userspace service."""
import re
import sys

SAMPLE = re.compile(r'\[memcg-pressure\] request=([0-9]{1,20}) cpu=1 peer=([0-9]{1,20}) victim=([0-9]{1,20}) used=([0-9]{1,20}) end=([0-9]{1,20}) cycles=([0-9]{1,20}) bound=([0-9]{1,20})', re.ASCII)
PASS = re.compile(r'\[memcg-peer\] PASS victim_tenant=([0-9]{1,20}) domain=([0-9]{1,20}) peer_tenant=([0-9]{1,20}) domain=([0-9]{1,20}) held_frames=1 unchanged_peer_kills=0', re.ASCII)


WEIGHTS = ('[memcg-weight] peer retained 800 at all three pressure samples',
           'MEMCG-WEIGHT victim retained 40 after reap',
           'MEMCG-PEER-WEIGHT new session default 100, configured 700 retained')


# These userspace checks run sequentially after reap, not during pressure.
POST_REAP = ('MEMCG-LAUNCH-REUSED 32 MiB after reap, peer mapping intact',
             'MEMCG-PEER-READBACK 1024 pages charged, validated and released')
PEER_CURRENT = re.compile(r'MEMCG-PEER-CURRENT before=([0-9]{1,19}) peak=([0-9]{1,19}) after=([0-9]{1,19})')


def check(lines, require_weights=False, require_post_reap=False, require_launch_domains=False):
    receipts = 0
    measured = False
    step = last = phase = 0
    ids = None
    weights = []
    for line in lines:
        line = line.rstrip('\r\n')
        if require_post_reap and ('MEMCG-LAUNCH' in line or 'MEMCG-PEER' in line):
            if line.startswith('MEMCG-PEER-CURRENT'):
                m = PEER_CURRENT.fullmatch(line)
                if measured or receipts != 1 or not m:
                    return False
                before, peak, after = map(int, m.groups())
                # Mirror the guest: page tables may survive munmap, so after
                # need not equal before. Both deltas must cover the 4 MiB map.
                # This fixture exposes memory.current as frame count * PAGE_SIZE.
                if (any(n % 4096 for n in (before, peak, after)) or
                        peak >= 1 << 63 or min(before, after) < 4096 or
                        peak - max(before, after) < 4 * 1024 * 1024):
                    return False
                measured = True
                continue
            if receipts < len(POST_REAP) and line == POST_REAP[receipts]:
                if phase != 2 or (receipts == 1 and not measured):
                    return False
                receipts += 1
                continue
            # Leave the reap and weight checks to their existing handlers. All
            # other guest outcomes (including FAIL and UNLIMITED) contradict
            # this quota run, even if followed by a valid-looking receipt.
            if 'MEMCG-LAUNCH-KILLED' not in line and line != WEIGHTS[2]:
                return False
        if '[memcg-pressure]' in line:
            match = SAMPLE.fullmatch(line)
            if not match:
                return False
            n, peer, victim, used, end, cycles, hz = map(int, match.groups())
            if max(cycles, hz) >= 1 << 64 or not (0 < peer < 64 and 0 < victim < 64):
                return False
            # The archive predates tenant-ledger launch binding. Never count
            # domain 1 (kernel self-tests) as a victim in a new fixture run.
            if require_launch_domains and (peer, victim) != (2, 3):
                return False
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
            # The peer prints its weight after measuring and before readback.
            if line == WEIGHTS[2] and require_post_reap and not (measured and receipts == 1):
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
            if phase != 2 or not match or (require_post_reap and receipts != len(POST_REAP)):
                return False
            vt, victim, pt, peer = map(int, match.groups())
            # The core scheduler reserves 0 and boot tenant 1, with 48-bit IDs.
            if require_launch_domains and not 1 < vt < pt < (1 << 48):
                return False
            if vt == pt or (peer, victim) != ids[:2]:
                return False
            phase = 3
    return phase == 3 and (not require_weights or len(weights) == 3)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('log')
    parser.add_argument('--require-weights', action='store_true')
    parser.add_argument('--require-post-reap', action='store_true',
                        help='require ordered parent reuse and peer readback receipts')
    parser.add_argument('--require-launch-domains', action='store_true',
                        help='require launch domain 3, peer 2 and fresh nonboot session IDs')
    args = parser.parse_args()
    with open(args.log, errors='replace') as src:
        sys.exit(0 if check(src, args.require_weights, args.require_post_reap, args.require_launch_domains) else 'invalid peer pressure evidence')
