"""Exercise scope pinning in an independent synthetic repository."""
import json
import os
import runpy
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


class Scope(unittest.TestCase):
    def test_replay(self):
        with tempfile.TemporaryDirectory(dir=os.getenv('JCODE_SCRATCH_DIR')) as tmp:
            base = Path(tmp)
            repo = base / 'fixture'
            root = Path(__file__).resolve().parents[1]
            for name in ('scripts/serverless-scope.py', 'docs/SERVERLESS-RELEASE-CONTRACT.md'):
                (repo / name).parent.mkdir(parents=True)
                shutil.copyfile(root / name, repo / name)
            (repo / '.gitignore').write_text('/ignored-pin\n')
            for args in (['init', '-q'], ['add', '.'], ['commit', '-qm', 'fixture']):
                subprocess.run(['git', *args], cwd=repo, check=True)
            efi, hw, pin = (base / n for n in ('efi', 'hardware', 'pin'))
            rootfs = base / 'root.tar'
            rootfs.write_bytes(b'worker and tool fixtures')
            efi.write_bytes(b'fixture')
            hw.write_bytes(b'configuration')

            def run(action, error='', stage='operator', *, record=pin, image=rootfs, hardware=hw, review=base / 'review.json'):
                result = subprocess.run([sys.executable, 'scripts/serverless-scope.py', action,
                    '--stage', stage, '--efi', efi, '--rootfs', image, '--hardware', hardware, '--record', record, '--review', review],
                    cwd=repo, text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, int(bool(error)), result.stderr)
                self.assertIn(error, result.stderr)
                if not error:
                    self.assertIn('Admission CLOSED', result.stdout)

            ignored = repo / 'ignored-pin'
            run('prepare', 'outside', record=ignored)
            self.assertFalse(ignored.exists())
            alias = base / 'efi-link'
            alias.hardlink_to(efi)
            run('prepare', 'distinct', image=alias)
            run('prepare', 'distinct', hardware=alias)
            root_alias = base / 'root-link'
            root_alias.hardlink_to(rootfs)
            run('prepare', 'distinct', hardware=root_alias)
            run('prepare', 'regular', hardware=base)
            # Copies have distinct inodes but cannot represent two roles.
            for source, target in ((efi, rootfs), (efi, hw), (rootfs, hw)):
                original = target.read_bytes()
                target.write_bytes(source.read_bytes())
                run('prepare', 'distinct file contents')
                target.write_bytes(original)
            self.assertFalse(pin.exists())

            other = base / 'other'
            subprocess.run(['git', 'clone', '-q', str(repo), str(other)], check=True)
            subprocess.run(['git', 'commit', '--allow-empty', '-qm', 'different HEAD'], cwd=other, check=True)
            with patch.dict(os.environ, GIT_DIR=str(other / '.git'), GIT_WORK_TREE=str(repo)):
                run('prepare', 'ambient Git override')
            self.assertFalse(pin.exists())
            run('prepare')
            with patch.dict(os.environ, GIT_INDEX_FILE=str(other / '.git/index')):
                run('check', 'ambient Git override')
            run('check')
            tracked = repo / '.gitignore'
            pristine = tracked.read_bytes()
            for flag in ('assume-unchanged', 'skip-worktree'):
                subprocess.run(['git', 'update-index', '--' + flag, tracked.name], cwd=repo, check=True)
                tracked.write_bytes(pristine + b'/another-rule\n')
                self.assertEqual(subprocess.check_output(['git', 'status', '--porcelain'], cwd=repo), b'')
                run('check', 'hidden index entries')
                tracked.write_bytes(pristine)
                subprocess.run(['git', 'update-index', '--no-' + flag, tracked.name], cwd=repo, check=True)
            run('check')
            # Git can normalize different bytes to the same blob, or ignore
            # an executable-bit change. Neither is an exact checkout.
            attrs = repo / '.git/info/attributes'
            attrs.write_text('.gitignore text eol=lf\n')
            tracked.write_bytes(pristine.replace(b'\n', b'\r\n'))
            subprocess.run(["git", "-c", "core.safecrlf=false", "add", tracked.name], cwd=repo, check=True)
            self.assertEqual(subprocess.check_output(['git', 'status', '--porcelain'], cwd=repo), b'')
            run('check', 'raw candidate mismatch')
            tracked.write_bytes(pristine)
            attrs.unlink()
            subprocess.run(["git", "add", tracked.name], cwd=repo, check=True)
            subprocess.run(['git', 'config', 'core.filemode', 'false'], cwd=repo, check=True)
            tracked.chmod(0o755)
            self.assertEqual(subprocess.check_output(['git', 'status', '--porcelain'], cwd=repo), b'')
            run('check', 'raw candidate mismatch')
            tracked.chmod(0o644)
            run('check')
            fifo = base / 'evidence.fifo'
            os.mkfifo(fifo)
            run('check', 'regular', record=fifo)
            run('review', 'regular', review=fifo)
            run('template')
            run('template', 'File exists')
            run('review', 'incomplete review')
            review = base / 'review.json'
            data = json.loads(review.read_text())
            data['charge_domain'].update(reuse='supported', enforcement='fixture', test_reference='fixture')
            for row in data['exclusions'].values():
                row.update(evidence='fixture', exposure='fixture')
                for role in ('owner', 'reviewer'):
                    row[role].update(name='fixture ' + role, date='2026-01-01', decision='accept', reference='fixture')
            review.write_text(json.dumps(data))
            run('review')
            run('review', 'differ', 'untrusted')
            run('prepare', 'File exists')
            run('check', 'differ', 'untrusted')
            for path in (efi, rootfs, hw, pin):
                original = path.read_bytes()
                path.write_bytes(original + b'x')
                run('check', 'differ')
                path.write_bytes(original)
            original = rootfs.read_bytes()
            rootfs.write_bytes(b'')
            run('check', 'empty input')
            rootfs.write_bytes(original)
            scope = runpy.run_path(str(repo / 'scripts/serverless-scope.py'))
            digest = scope["digest"]

            # A previously hashed input may change while reading a later one.
            for change in ('overwrite', 'replace', 'alias'):
                original = efi.read_bytes()

                def drift(stream):
                    if Path(stream.name) == rootfs:
                        if change == 'overwrite':
                            efi.write_bytes(b'X' * len(original))
                        elif change == 'replace':
                            replacement = base / 'replacement'
                            replacement.write_bytes(original)
                            replacement.replace(efi)
                        else:
                            efi.unlink()
                            efi.hardlink_to(hw)
                    return digest(stream)

                scope['record'].__globals__['digest'] = drift
                with self.assertRaisesRegex(ValueError, 'changed during scope measurement'):
                    scope['record'](efi, rootfs, hw, 'operator')
                efi.unlink()
                efi.write_bytes(original)
            run('check')

            def advance(stream):
                if Path(stream.name) == rootfs:
                    subprocess.run(['git', 'commit', '--allow-empty', '-qm', 'next candidate'], cwd=repo, check=True)
                return digest(stream)
            scope['record'].__globals__['digest'] = advance
            with self.assertRaisesRegex(ValueError, 'changed during scope measurement'):
                scope['record'](efi, rootfs, hw, 'operator')
            run('check', 'differ')
            (repo / 'untracked').touch()
            run('check', 'clean candidate')


if __name__ == '__main__':
    unittest.main()
