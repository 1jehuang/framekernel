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
# Mask only complete labeled metadata, never standalone numeric or hex IDs.
METADATA = re.compile(
    r'\bjob\s+`\d{8}T\d{6}-[\w.-]+-\d+-\d+`'
    r'|\bVerus\s+`0\.\d{4}\.\d{2}\.\d{2}\.[0-9a-fA-F]{7}`'
)
REFERENCE = re.compile(r'\b[0-9a-fA-F]{7,64}\b')


def verify(repo, revision=None):
    def git(*args, raw=False):
        output = subprocess.check_output(['git', '--no-replace-objects', '-C', repo, *args], encoding='utf-8')
        return output if raw else output.strip()

    head = git('rev-parse', '--verify', '--end-of-options', (revision or 'HEAD') + '^{commit}')
    checklist = ((repo / CHECKLIST).read_text(encoding='utf-8') if revision is None
                 else git('cat-file', 'blob', f'{head}:{CHECKLIST.as_posix()}', raw=True))
    errors = []
    refs = {}
    for n, line in enumerate(checklist.splitlines(), 1):
        remainder = ARTIFACT.sub(' ', line)
        if '`sha256:' in remainder:
            errors.append(f'{CHECKLIST}:{n}: malformed SHA-256 artifact declaration')
        for token in REFERENCE.findall(METADATA.sub(' ', remainder)):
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
            reason = f'cannot establish ancestry from {head}'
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
    parser.add_argument('--revision', help='read the checklist from this commit and verify ancestry against it (default: working checklist against HEAD)')
    try:
        args = parser.parse_args()
        sys.exit(verify(args.repo, args.revision))
    except UnicodeDecodeError as exc:
        sys.exit(f'Invalid UTF-8 input: {exc}')
    except (OSError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
