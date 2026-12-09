#!/usr/bin/env python3
"""Check standalone 7-to-64 hex evidence IDs (bare or backticked) in the checklist.

Run from any directory with a full checkout. Verifies identity and ancestry,
not whether the cited change substantiates the surrounding claim.
"""
import argparse
from pathlib import Path
import re
import subprocess
import sys


CHECKLIST = Path('docs/SERVERLESS-VERIFICATION-TODO.md')
# Explicit artifact digests are not commit references or verified artifacts.
ARTIFACT = re.compile(r'`sha256:[0-9a-fA-F]{64}`')
REFERENCE = re.compile(r'\b[0-9a-fA-F]{7,64}\b')


def verify(repo):
    def git(*args):
        return subprocess.check_output(['git', '--no-replace-objects', '-C', repo, *args], text=True).strip()

    head = git('rev-parse', '--verify', 'HEAD^{commit}')
    errors = []
    refs = {}
    for n, line in enumerate((repo / CHECKLIST).read_text(encoding='utf-8').splitlines(), 1):
        for token in REFERENCE.findall(ARTIFACT.sub('', line)):
            refs.setdefault(token.lower(), n)
    if not refs:
        errors.append(f'{CHECKLIST}: no evidence commit references found')
    commits = set()
    for token, n in refs.items():
        matches = git('rev-parse', '--disambiguate=' + token).splitlines()
        if len(matches) != 1:
            reason = 'ambiguous' if matches else 'missing'
        elif git('cat-file', '-t', matches[0]) != 'commit':
            reason = 'not a commit'
        elif subprocess.run(['git', '--no-replace-objects', '-C', repo, 'merge-base', '--is-ancestor', matches[0], head]).returncode:
            reason = 'cannot establish ancestry from HEAD'
        else:
            commits.add(matches[0])
            print(f'{token} {matches[0]}')
            continue
        errors.append(f'{CHECKLIST}:{n}: {token}: {reason}')
    if errors:
        print('\n'.join(errors), file=sys.stderr)
        return 1
    print(f'Verified {len(commits)} distinct evidence commits against {head}.')
    return 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[1])
    try:
        sys.exit(verify(parser.parse_args().repo))
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
