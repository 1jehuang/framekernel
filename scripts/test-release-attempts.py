"""Exercise local receipt publication in a private fixture, without any runners."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class Attempts(unittest.TestCase):
    def test_verify_all_requires_fresh_selected_results(self):
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            repo = Path(tmp)
            scripts = repo / 'scripts'
            scripts.mkdir()
            for name in ('verify-all.sh', 'check-revision-tree.py'):
                shutil.copy2(Path(__file__).with_name(name), scripts)
            (scripts / 'test-release-attempts.py').write_text('print("fixture")\n')
            (repo / 'unused.input').touch()
            for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'fixture']):
                subprocess.run(['git', *args], cwd=repo, check=True)

            def run(pattern='^release-attempts$', temp=tmp, limit='2'):
                return subprocess.run([scripts / 'verify-all.sh', '--rev', 'HEAD', '--only', pattern],
                    cwd=repo, env=dict(os.environ, TMPDIR=temp, RK_VA_LOCAL='1', RK_VA_HEAVY=limit),
                    text=True, capture_output=True)

            good = run()
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertIn('PASS', good.stdout)
            self.assertEqual(run('^no-gates$').returncode, 2)
            missing = run(temp=str(repo / 'absent'))
            self.assertEqual(missing.returncode, 1)
            self.assertIn('missing or malformed result', missing.stderr)
            for limit in ('0', '-1', '08', '1+1', '18446744073709551616'):
                self.assertEqual(run(limit=limit).returncode, 2, limit)
            driver = scripts / 'verify-all.sh'
            original = driver.read_text()
            entry = next(line for line in original.splitlines() if '"release-attempts|' in line)
            driver.write_text(original.replace(entry, entry + '\n' + entry))
            duplicate = run()
            self.assertEqual(duplicate.returncode, 2)
            self.assertIn('duplicate gate', duplicate.stderr)
            # Fault injection after the child exits, before the verdict reader.
            for suffix in ('1 0\\n', '\\n', '\\000'):
                inject = f'printf "{suffix}" >>"$out/release-attempts.rc"'
                driver.write_text(original.replace('\nfail=0\n', f'\n{inject}\nfail=0\n'))
                bad = run()
                self.assertEqual(bad.returncode, 1, bad)
                self.assertIn('missing or malformed result', bad.stderr)
                self.assertNotIn('PASS', bad.stdout)
            driver.write_text(original)
            attrs = repo / '.git/info/attributes'
            attrs.parent.mkdir(exist_ok=True)
            attrs.write_text('unused.input export-ignore\n')
            changed = run()
            self.assertEqual(changed.returncode, 1)
            self.assertIn('FAIL', changed.stdout)
            self.assertNotIn('PASS', changed.stdout)

    def test_guest_revision_inputs(self):
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            repo = Path(tmp)
            scripts = repo / 'scripts'
            scripts.mkdir()
            runners = ('run-qemu-live-worker-revision.sh', 'verify-bios-dma-revision.sh')
            injectors = ('run-qemu-nvme-command-timeout.sh', 'run-qemu-nvme-reset-timeout.sh',
                         'verify-e1000-timeout.sh')
            for name in (*runners, *injectors, 'check-revision-tree.py'):
                shutil.copy2(Path(__file__).with_name(name), scripts)
            build = scripts / 'build-usertests.sh'
            build.write_text('#!/bin/sh\ncat source.input\nexit 42\n')
            build.chmod(0o755)

            def git(*args):
                return subprocess.check_output(['git', *args], cwd=repo, text=True).strip()

            git('init', '-q')
            source = repo / 'source.input'
            source.write_text('original\n')
            git('add', '.')
            git('commit', '-qm', 'original')
            rev = git('rev-parse', 'HEAD')
            tree = git('rev-parse', 'HEAD^{tree}')
            source.write_text('replacement\n')
            git('commit', '-qam', 'replacement')
            git('replace', rev, 'HEAD')
            attrs = repo / '.git/info/attributes'
            attrs.parent.mkdir(exist_ok=True)
            for runner in runners:
                def run():
                    return subprocess.run([scripts / runner, rev], cwd=repo, text=True,
                        env=dict(os.environ, PEER_WORKER_BIN=str(source)), capture_output=True)

                attrs.write_text('source.input export-ignore\n')
                refused = run()
                self.assertIn('missing release input:', refused.stderr)
                self.assertNotEqual(refused.returncode, 42)
                attrs.write_text('')
                result = run()
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertEqual(result.stdout.splitlines()[-1], 'original')
                evidence = Path(result.stdout.splitlines()[0].split(' in ', 1)[1])
                self.assertEqual((evidence / 'source-tree').read_text().strip(), tree)
                self.assertEqual((evidence / 'revision').read_text().strip(), rev)

            # No driver sources in this fixture: reaching the injection
            # step must fail before any build, never launch a real guest.
            for injector in injectors:
                args = ['intel', rev] if 'nvme' in injector else [rev]
                for omitted in (True, False):
                    attrs.write_text('source.input export-ignore\n' if omitted else '')
                    result = subprocess.run([scripts / injector, *args], cwd=repo,
                        env=dict(os.environ, TMPDIR=tmp), text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    if omitted:
                        self.assertIn('missing release input:', result.stderr)
                        self.assertNotIn('Verified pre-injection', result.stdout)
                    else:
                        self.assertIn(f'Verified pre-injection source tree: {tree}', result.stdout)
                        self.assertIn('FileNotFoundError', result.stderr)

    def test_repeated_and_concurrent_runs(self):
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            repo = Path(tmp) / 'fixture'
            scripts = repo / 'scripts'
            scripts.mkdir(parents=True)
            shutil.copy2(Path(__file__).with_name('release-gate.sh'), scripts)
            shutil.copy2(Path(__file__).with_name('check-revision-tree.py'), scripts)
            for name, code in {
                # A shared extraction would silently turn a failing lint green.
                'light-gates.sh': 'set -e\ntouch light.marker\n'
                                  'echo "raise SystemExit(0)" > scripts/lint-syscall-panics.py',
                'run-qemu.sh': 'test ! -e light.marker && test ! -e wiring.marker && '
                               'test ! -e lint.marker && cat boot.input',
                'cloud-qemu.sh': 'test "$RK_NO_LAUNCH" = 1 && echo simulated',
            }.items():
                p = scripts / name
                p.write_text('#!/bin/sh\n' + code + '\n')
                p.chmod(0o755)
            (scripts / 'check-proof-wiring.py').write_text(
                'from pathlib import Path\n'
                'if any(Path(".").glob("*.marker")): raise SystemExit(2)\n'
                'Path("wiring.marker").touch()\n')
            (scripts / 'lint-syscall-panics.py').write_text(
                'import os\nopen("lint.marker", "w").close()\n'
                'raise SystemExit(int(os.environ["FIXTURE_LINT"]))\n')
            (repo / 'boot.input').write_bytes(b'fixture-boot\n')
            (repo / 'revision.input').write_bytes(b'$Format:%H$\n')
            for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'fixture']):
                subprocess.run(['git', *args], cwd=repo, check=True)
            rev = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip()
            tree = subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=repo, text=True).strip()
            (repo / 'boot.input').write_bytes(b'dirty checkout\n')
            base = repo / 'target/release-gate'
            current = base / (rev[:12] + '.txt')

            def run(skip, expected, temp=tmp, lint=0):
                env = dict(os.environ, TMPDIR=temp, RELEASE_GATE_SKIP_CLOUD=str(skip),
                           FIXTURE_LINT=str(lint))
                env.pop('GIT_NO_REPLACE_OBJECTS', None)
                result = subprocess.run(['scripts/release-gate.sh'], cwd=repo,
                    env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                return current.read_text()

            first = run(0, 0)
            self.assertTrue(first.endswith('verdict GREEN\n'))
            self.assertIn('syscall-panics rc=0\n', first)
            attrs = repo / '.git/info/attributes'
            attrs.parent.mkdir(exist_ok=True)
            for rule in ('revision.input export-ignore', 'revision.input export-subst'):
                attrs.write_text(rule + '\n')
                refused = run(0, 2)
                self.assertNotIn(' rc=', refused)
                self.assertNotIn('verdict', refused)
            attrs.write_text('')
            first = run(0, 0)
            with current.with_suffix('.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                self.assertEqual(run(1, 2), first)
            # Interrupt before archive creation: old success must not be current.
            interrupted = run(1, 2, str(repo / 'missing'))
            self.assertNotIn('verdict', interrupted)
            second = run(1, 1)
            self.assertTrue(second.endswith('verdict RED\n'))
            lint_red = run(0, 1, lint=1)
            self.assertIn('syscall-panics rc=1\n', lint_red)
            self.assertTrue(lint_red.endswith('verdict RED\n'))
            # A local replacement must not keep the candidate ID but boot a
            # different tree. The replacement exists only in this fixture.
            subprocess.run(['git', 'add', 'boot.input'], cwd=repo, check=True)
            other = subprocess.check_output(['git', 'write-tree'], cwd=repo, text=True).strip()
            self.assertNotEqual(other, tree)
            replacement = subprocess.check_output(['git', 'commit-tree', other, '-m', 'replacement'],
                                                   cwd=repo, text=True).strip()
            subprocess.run(['git', 'replace', rev, replacement], cwd=repo, check=True)
            replaced = run(0, 0)
            self.assertTrue(replaced.startswith(f'rev {rev}\ntree {tree}\n'))
            for receipt in (first, interrupted, second, lint_red, replaced):
                attempt = base / receipt.splitlines()[3].split()[1]
                self.assertEqual((attempt / 'receipt.txt').read_text(), receipt)
                if receipt != interrupted:
                    self.assertIn('run-qemu rc=0\n', receipt)
                    self.assertEqual((attempt / 'run-qemu.log').read_bytes(), b'fixture-boot\n')

            # The public header identifies the live attempt, not a prior run.
            (scripts / 'cloud-qemu.sh').write_text('''#!/usr/bin/env python3
import os, sys
from pathlib import Path
if sys.argv[-1] == 'scripts/kani-safety-harnesses.sh':
    base = Path(os.environ['FIXTURE_BASE'])
    header = (base / (sys.argv[3][:12] + '.txt')).read_text()
    attempt = dict(line.split() for line in header.splitlines())['attempt']
    receipt = base / attempt / 'receipt.txt'
    original = receipt.read_text()
    old, new = os.environ['FIXTURE_OLD'], os.environ['FIXTURE_NEW']
    assert original.count(old) == 1
    receipt.write_text(original.replace(old, new))
    (base / 'altered').write_text(attempt)
''')
            for lint, old, new in ((1, 'syscall-panics rc=1', 'syscall-panics rc=0'),
                                   (0, f'tree {tree}', f'tree {other}')):
                with self.subTest(altered=old):
                    env = dict(os.environ, TMPDIR=tmp, RELEASE_GATE_SKIP_CLOUD='0',
                               FIXTURE_BASE=str(base), FIXTURE_LINT=str(lint),
                               FIXTURE_OLD=old, FIXTURE_NEW=new)
                    result = subprocess.run(['scripts/release-gate.sh'], cwd=repo,
                        env=env, text=True, capture_output=True)
                    public = current.read_text()
                    self.assertIn(f"attempt {(base / 'altered').read_text()}\n", public)
                    (base / 'altered').unlink()
                    self.assertNotEqual(result.returncode, 0, result)
                    self.assertNotIn('verdict GREEN', public)


if __name__ == '__main__':
    unittest.main()
