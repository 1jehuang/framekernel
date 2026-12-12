#!/usr/bin/env python3
"""Check supplied host-loss recovery samples against the worker durability gate.

Preassign IDs 0..planned-1, one per distinct tenant/commit pair to recover. Keep failed
rows. Use canonical lowercase physical host IDs and exact tenant and commit IDs.
Hash the full committed and recovered fixture independently (lowercase SHA-256
hex). Count all missing acknowledgements and cross-tenant restores, including
retries. Record host loss, replacement readiness and completed worker read on
one monotonic observer clock. Only a validated read result is 'matched'.

Checks reported observations only, not host identity, clock provenance, actual
host loss, ledger completeness or the underlying bytes.
"""
import argparse
import csv
import re
import sys

HEADER = (
    'sample,source_host,replacement_host,tenant,restored_tenant,ack_commit,restored_commit,'
    'fixture_bytes,committed_sha256,restored_sha256,missing_acks,cross_tenant_restores,'
    'host_loss_ns,replacement_ready_ns,read_result_ns,status'
).split(',')
BUDGET_NS = 120_000_000_000


def check(stream, planned):
    if planned < 1:
        raise ValueError('at least one planned recovery required')
    rows = csv.reader(stream, strict=True)
    if next(rows, []) != HEADER:
        raise ValueError('unexpected header')
    seen = set()
    commits = set()
    worst = 0
    for line, row in enumerate(rows, 2):
        if len(row) != len(HEADER) or row[-1] != 'matched':
            raise ValueError(f'line {line}: incomplete row or unsuccessful read')
        (sample, source, replacement, tenant, owner, ack, restored, size, digest,
         recovered, missing, foreign, loss, ready, result, _) = row
        numbers = sample, size, missing, foreign, loss, ready, result
        if not all(s.isascii() and s.isdecimal() for s in numbers):
            raise ValueError(f'line {line}: expected unsigned decimal fields')
        i, size, missing, foreign, loss, ready, result = map(int, numbers)
        if i >= planned or i in seen:
            raise ValueError(f'line {line}: duplicate or out-of-range sample')
        seen.add(i)
        if not all(re.fullmatch(r'[a-z0-9][a-z0-9._:-]*', h) for h in (source, replacement)) or source == replacement:
            raise ValueError(f'line {line}: expected distinct physical host IDs')
        if not tenant.strip() or tenant != owner or foreign:
            raise ValueError(f'line {line}: invalid tenant or cross-tenant restore')
        if not ack.strip() or ack != restored or missing:
            raise ValueError(f'line {line}: missing or mismatched acknowledged commit')
        if (tenant, ack) in commits:
            raise ValueError(f'line {line}: duplicate acknowledged commit for tenant')
        commits.add((tenant, ack))
        if size != 1 << 30 or not re.fullmatch('[0-9a-f]{64}', digest) or digest != recovered:
            raise ValueError(f'line {line}: expected matching 1 GiB fixture hashes')
        if not loss <= ready < result:
            raise ValueError(f'line {line}: invalid event order')
        worst = max(worst, result - ready)
    if len(seen) != planned:
        raise ValueError(f'got {len(seen)} of {planned} planned recoveries')
    return worst


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__, epilog='CSV: ' + ','.join(HEADER),
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('samples', type=argparse.FileType('r', encoding='utf8'))
    parser.add_argument('--planned', type=int, required=True)
    args = parser.parse_args()
    try:
        worst = check(args.samples, args.planned)
    except (ValueError, OSError, csv.Error) as e:
        sys.exit(f'invalid recovery evidence: {e}')
    print(f'recoveries={args.planned} max_ready_to_read_ns={worst} budget_ns={BUDGET_NS}')
    sys.exit(0 if worst <= BUDGET_NS else 1)
