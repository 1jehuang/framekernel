"""Require exactly one axiom verdict per theorem named by Audit.lean."""
import re
import sys
from pathlib import Path

ALLOWED = {'propext', 'Classical.choice', 'Quot.sound'}


def check(source, output):
    expected = re.findall(r'^\s*#print\s+axioms\s+(\S+)\s*$', source, re.M)
    if not expected or len(expected) != len(set(expected)):
        raise ValueError('empty or duplicate theorem inventory')
    pending = set(expected)
    for line in output.splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(r"'([^']+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]+)\])", line)
        if not m or m[1] not in pending:
            raise ValueError(f'unexpected audit output: {line}')
        pending.remove(m[1])
        if m[2]:
            axioms = [a.strip() for a in m[2].split(',')]
            if len(axioms) != len(set(axioms)) or not set(axioms) <= ALLOWED:
                raise ValueError(f'duplicate or unapproved axiom for {m[1]}')
    if pending:
        raise ValueError('missing verdict: ' + ', '.join(sorted(pending)))
    return len(expected)


if __name__ == '__main__':
    try:
        count = check(*(Path(p).read_text() for p in sys.argv[1:]))
    except (ValueError, OSError) as exc:
        sys.exit(str(exc))
    print(f'Axiom audit: all {count} theorem verdicts checked')
