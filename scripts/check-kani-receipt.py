#!/usr/bin/env python3
"""Reject missing/extra Kani harnesses and unrelated should-panic failures."""
import re
import sys
from pathlib import Path

RESEED = 'rng::reseed_proofs::prove_every_generator_reseeded_after_copy'
EQUIV = 'rng::reseed_proofs::prove_seed_wipe_summary_exact'
WIPE = 'hal :: rng :: wipe_bytes -> summarize_seed_wipe'
CONTROLS = {
    'cow_fork_race::mutant_cow_install_skips_unshare': 'race(kani::any(), true, false)',
    'cow_fork_race::mutant_cow_install_skips_share_recheck': 'race(kani::any(), false, true)',
}


def check(text, expected):
    remaining = set(expected)
    if not remaining or len(remaining) != len(expected):
        raise ValueError('empty or duplicate harness request')
    blocks = re.split(r'^Checking harness (\S+)\.\.\.$', text, flags=re.M)
    if RESEED in blocks[1::2] and EQUIV not in blocks[1::2]:
        raise ValueError('missing independent seed wipe proof')
    for name, block in zip(blocks[1::2], blocks[2::2]):
        stubs = re.findall(r'^\s*- Stub: (.*)$', block, re.M)
        if stubs != ([WIPE] if name == RESEED else []):
            raise ValueError(f'unexpected substitutions: {name}')
        matches = [h for h in remaining if name == h or name.endswith('::' + h)]
        if len(matches) != 1:
            raise ValueError(f'unexpected or ambiguous harness: {name}')
        remaining.remove(matches[0])
        control = CONTROLS.get(name)
        verdict = 'SUCCESSFUL' + (' (encountered one or more panics as expected)' if control else '')
        if re.findall(r'^VERIFICATION:- (.*)$', block, re.M) != [verdict]:
            raise ValueError(f'incorrect verdict: {name}')
        failures = re.findall(r'^Failed Checks: (.*)$', block, re.M)
        if failures != ([f'assertion failed: {control}'] if control else []):
            raise ValueError(f'unexpected failing assertion: {name}')
        counts = re.findall(r'^ \*\* (\d+) of (\d+) failed(?: \((\d+) unreachable\))?$', block, re.M)
        if len(counts) != 1:
            raise ValueError(f'missing or ambiguous check count: {name}')
        failed, total, unreachable = counts[0]
        if int(failed) != int(control is not None) or int(total) <= int(unreachable or 0):
            raise ValueError(f'invalid check count: {name}')
    if remaining:
        raise ValueError(f'missing harnesses: {sorted(remaining)}')


def selftest():
    name, assertion = next(iter(CONTROLS.items()))
    positive = 'Checking harness demo::good...\n ** 0 of 7 failed\nVERIFICATION:- SUCCESSFUL\n'
    negative = (f'Checking harness {name}...\n ** 1 of 337 failed (8 unreachable)\n'
                f'Failed Checks: assertion failed: {assertion}\n'
                'VERIFICATION:- SUCCESSFUL (encountered one or more panics as expected)\n')
    expected = ['good', name]
    text = positive + negative
    check(text, expected)
    caller = positive.replace('demo::good...', f'{RESEED}...\n  - Stub: {WIPE}')
    proof = positive.replace('demo::good', EQUIV)
    check(caller + proof, [RESEED, EQUIV])
    for bad, names in [(caller, [RESEED]), (caller.replace(WIPE, 'other') + proof, [RESEED, EQUIV]),
                       (caller + proof + f'  - Stub: {WIPE}\n', [RESEED, EQUIV])]:
        try:
            check(bad, names)
        except ValueError:
            continue
        raise ValueError('accepted unverified seed wipe substitution')
    for bad in (positive, negative, text + positive, text.replace(assertion, 'unrelated'),
                text.replace('1 of', '2 of'), text.replace('0 of 7', '0 of 0'),
                text.replace('7 failed\n', '7 failed (7 unreachable)\n'), text.replace('SUCCESSFUL', 'FAILED'),
                text.replace('demo::good', 'demo::good_extra')):
        try:
            check(bad, expected)
        except ValueError:
            continue
        raise ValueError('accepted corrupt Kani receipt')


if __name__ == '__main__':
    try:
        selftest()
        check(Path(sys.argv[1]).read_text(), sys.argv[2:])
    except ValueError as error:
        sys.exit(f'kani-receipt: {error}')
    print(f'kani-receipt: confirmed {len(sys.argv) - 2} harness verdicts')
