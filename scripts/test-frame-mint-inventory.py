"""Source-inventory regression tests. No Rust build or guest is required."""
from pathlib import Path
import shutil
import os
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class FrameMintInventory(unittest.TestCase):
    def test_unregistered_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hal = root / 'crates/hal/src'
            shutil.copytree(ROOT / 'crates/hal/src', hal)
            scripts = root / 'scripts'
            scripts.mkdir()
            guard = scripts / 'check-frame-mints.sh'
            shutil.copyfile(ROOT / 'scripts' / guard.name, guard)

            def run():
                return subprocess.run(['bash', guard], capture_output=True, text=True)

            baseline = run()
            self.assertEqual(baseline.returncode, 0, baseline.stdout + baseline.stderr)
            for name in ('nested/pagebuf.rs', 'mm_proofs.rs'):
                with self.subTest(name=name):
                    path = hal / name
                    path.parent.mkdir(exist_ok=True)
                    original = path.read_bytes() if path.exists() else None
                    with path.open('ab') as output:
                        output.write(b'\nfn fixture() { let _ = mm::alloc_frame(); }\n')
                    result = run()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(f'{name}: 1 uncharged frame sites, registry says 0', result.stdout)
                    if original is None:
                        path.unlink()
                    else:
                        path.write_bytes(original)

            linked = hal / 'linked'
            target = root / 'extra'
            target.mkdir()
            (target / 'module.rs').write_text('fn mint() { let _ = mm::alloc_frame(); }')
            linked.symlink_to(target, target_is_directory=True)
            result = run()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('linked: symlink directory not inventoried', result.stdout)
            linked.unlink()

            # An unreadable subtree is not an empty subtree. Privileged
            # runners may still enumerate it despite the mode bits.
            hidden = hal / 'unreadable'
            hidden.mkdir()
            hidden.chmod(0)
            try:
                if not os.access(hidden, os.R_OK):
                    result = run()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('could not enumerate source directory', result.stdout)
            finally:
                hidden.chmod(0o700)

            # Validate the registry in both directions: losing a listed
            # source must not make its expected sites silently disappear.
            (hal / 'pagebuf.rs').unlink()
            result = run()
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('pagebuf.rs: registered source file missing', result.stdout)


if __name__ == '__main__':
    unittest.main()
