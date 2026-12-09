"""Validate a guest conformance table and raw QEMU exit code."""
import re
import sys
from collections import Counter
from pathlib import Path


def passed(rc, lines, required_cases=()):
    if rc != 33:
        return False
    counts = Counter()
    cases = set()
    summary = None
    for line in lines:
        if summary is not None:
            return False
        if line.startswith('LTP xfail-list '):
            continue
        match = re.fullmatch(r'LTP summary pass=(\d+) fail=(\d+) xfail=(\d+) xpass=(\d+) total=(\d+)', line)
        if match:
            summary = tuple(map(int, match.groups()))
            continue
        match = re.fullmatch(r'LTP (\S+)\s+(PASS|FAIL|XFAIL|XPASS)(?: .*)?', line)
        if not match or match[1] in cases:
            return False
        cases.add(match[1])
        counts[match[2]] += 1
    if required_cases and (cases != set(required_cases) or counts['PASS'] != len(cases)):
        return False
    return bool(cases) and not counts['FAIL'] and summary == (
        counts['PASS'], counts['FAIL'], counts['XFAIL'], counts['XPASS'], len(cases))


if __name__ == '__main__':
    sys.exit(0 if passed(int(sys.argv[1]), Path(sys.argv[2]).read_text().splitlines(), sys.argv[3:]) else 1)
