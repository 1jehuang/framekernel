#!/usr/bin/env python3
"""Exercise the evidence verifier on a disposable repository, without network access."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


VERIFY = Path(__file__).resolve().with_name('verify-serverless-evidence.py')


class EvidenceGate(unittest.TestCase):
    def test_controls(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args, text=None):
                return subprocess.check_output(['git', '-C', tmp, *args], input=text, text=True).strip()

            git('init', '-q')
            git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgSign=false', 'commit', '--allow-empty', '-qm', 'fixture')
            head = git('rev-parse', 'HEAD')
            # A genuine commit object from another history. No ref, branch,
            # worktree or network needed: resolution alone must not pass it.
            tree = git('rev-parse', 'HEAD^{tree}')
            other = git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid',
                        '-c', 'commit.gpgSign=false', 'commit-tree', tree, '-m', 'unrelated root')
            blob = git('hash-object', '-w', '--stdin', text='not evidence')
            checklist = Path(tmp, 'docs/SERVERLESS-VERIFICATION-TODO.md')
            checklist.parent.mkdir()
            metadata = 'job `20261211T064419-jeremy-2076312-19372`, Verus `0.2026.11.29.f823b28`'
            for line, error in [(f'{head[:7]} and `{head}`', None), ('0' * 40, 'missing'),
                                (metadata, 'no evidence'),
                                (f'`{head}`: {metadata}', None),
                                (f'{metadata} and 2076312', '2076312: missing'),
                                (f'{metadata} and `f823b28`', 'f823b28: missing'),
                                (f'{metadata} and `{other}`', 'cannot establish ancestry'),
                                (f'{head[:7]} and `{blob}`', 'not a commit'),
                                (f'{head[:7]} and `{other}`', 'cannot establish ancestry'),
                                (head + ' `sha256:' + 'a' * 64 + '`', None),
                                (head + ' `sha256:abc`', 'malformed SHA-256'),
                                (head + ' `sha256:' + 'g' * 64 + '`', 'malformed SHA-256'),
                                (head + ' `sha256:' + 'a' * 65 + '`', 'malformed SHA-256'),
                                (head + ' `sha256:' + 'a' * 64, 'malformed SHA-256'),
                                ('`sha256:' + 'a' * 64 + '`', 'no evidence'),
                                (head + ' ' + 'a' * 64, 'missing'),
                                ('no refs', 'no evidence')]:
                with self.subTest(line=line):
                    checklist.write_text(line, encoding='utf-8')
                    run = subprocess.run([sys.executable, VERIFY, '--repo', tmp], text=True, capture_output=True)
                    self.assertEqual(run.returncode, int(error is not None), run.stderr)
                    if error:
                        self.assertIn(error, run.stderr)
                    else:
                        self.assertIn(f'Verified 1 distinct evidence commits against {head}.', run.stdout)

            def commit_checklist(contents):
                checklist.write_text(contents, encoding='utf-8')
                git('add', str(checklist))
                git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid',
                    '-c', 'commit.gpgSign=false', 'commit', '-qm', 'candidate checklist')
                return git('rev-parse', 'HEAD')

            good = commit_checklist(head)
            bad = commit_checklist('\n\n' + other + '\n')
            checklist.write_text(head, encoding='utf-8')
            for revision, expected in [(good, 0), (bad, 1), (head, 1)]:
                run = subprocess.run([sys.executable, VERIFY, '--repo', tmp, '--revision', revision],
                                     text=True, capture_output=True)
                self.assertEqual(run.returncode, expected, run.stderr)
                if revision == good:
                    self.assertIn(f'against {good}.', run.stdout)
                elif revision == bad:
                    self.assertIn(f'{checklist.name}:3: {other}: cannot establish ancestry', run.stderr)

            checklist.write_bytes(head.encode('ascii') + b'\n\xff')
            git('add', str(checklist))
            git('-c', 'user.name=Fixture', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgSign=false', 'commit', '-qm', 'invalid UTF-8 fixture')
            for args in ([], ['--revision', 'HEAD']):
                run = subprocess.run([sys.executable, VERIFY, '--repo', tmp, *args],
                                     text=True, capture_output=True)
                self.assertEqual(run.returncode, 1)
                self.assertEqual(run.stdout, '')
                self.assertIn('Invalid UTF-8', run.stderr)
                self.assertNotIn('Traceback', run.stderr)


if __name__ == '__main__':
    unittest.main()
