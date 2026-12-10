import hashlib
import io
import runpy
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch


class IndexInput(unittest.TestCase):
    def test_replaced_source_is_not_overwritten(self):
        index = runpy.run_path(str(Path(__file__).with_name('rk-tar-index.py')))['main']
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'root.tar'
            replacement = Path(d) / 'new.tar'
            for path, name in ((p, 'worker'), (replacement, 'replacement')):
                with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as t:
                    t.addfile(tarfile.TarInfo(name))
            expected = replacement.read_bytes()
            getmembers = tarfile.TarFile.getmembers
            def swap_after_metadata(t):
                members = getmembers(t)
                replacement.replace(p)
                return members
            with patch.object(tarfile.TarFile, 'getmembers', swap_after_metadata):
                with self.assertRaisesRegex(OSError, 'input archive replaced'):
                    index(str(p))
            self.assertEqual(p.read_bytes(), expected)
            self.assertEqual(list(Path(d).iterdir()), [p])

    def test_replace_failure_leaves_only_original(self):
        index = runpy.run_path(str(Path(__file__).with_name('rk-tar-index.py')))['main']
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'root.tar'
            with tarfile.open(p, 'w', format=tarfile.USTAR_FORMAT) as t:
                t.addfile(tarfile.TarInfo('worker'))
            before = p.read_bytes()
            with patch('os.replace', side_effect=OSError('forced replace failure')):
                with self.assertRaisesRegex(OSError, 'forced replace failure'):
                    index(str(p))
            self.assertEqual(p.read_bytes(), before)
            self.assertEqual(list(Path(d).iterdir()), [p])

    def test_private_archive_and_unrelated_sibling(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'root.tar'
            with tarfile.open(p, 'w', format=tarfile.USTAR_FORMAT) as t:
                t.addfile(tarfile.TarInfo('worker'))
            p.chmod(0o600)
            sibling = Path(d) / 'root.tar.rk-index.tmp'
            sibling.write_bytes(b'unrelated')
            subprocess.run([sys.executable, Path(__file__).with_name('rk-tar-index.py'), p], check=True, capture_output=True)
            self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sibling.read_bytes(), b'unrelated')
            self.assertEqual(set(Path(d).iterdir()), {p, sibling})

    def test_member_paths(self):
        for name, allowed in (('./bin//./worker', True), ('/bin/worker', False),
                              ('bin/../worker', False)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                p = Path(d) / 'root.tar'
                with tarfile.open(p, 'w', format=tarfile.USTAR_FORMAT) as t:
                    root = tarfile.TarInfo('.')
                    root.type = tarfile.DIRTYPE
                    t.addfile(root)
                    t.addfile(tarfile.TarInfo(name))
                before = p.read_bytes()
                result = subprocess.run([sys.executable, Path(__file__).with_name('rk-tar-index.py'), p], capture_output=True)
                if not allowed:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(p.read_bytes(), before)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                with tarfile.open(p, 'r:') as t:
                    index = t.extractfile('.rk-index').read()
                self.assertEqual(struct.unpack_from('<I', index, 8)[0], 1)
                length = struct.unpack_from('<H', index, 24 + 4)[0]
                self.assertEqual(index[80:80+length], b'/bin/worker')

    def test_only_guest_regular_types_are_indexed(self):
        index = runpy.run_path(str(Path(__file__).with_name('rk-tar-index.py')))['main']
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'root.tar'
            with tarfile.open(path, 'w', format=tarfile.USTAR_FORMAT) as archive:
                for name, kind in [('contig', tarfile.CONTTYPE), ('worker', tarfile.REGTYPE)]:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    archive.addfile(member)
            index(path)
            with tarfile.open(path, 'r:') as archive:
                data = archive.extractfile('.rk-index').read()
            self.assertEqual(struct.unpack_from('<I', data, 8)[0], 1)
            self.assertEqual(data[80:87], b'/worker')

    def test_offsets_address_raw_media(self):
        payload = b'worker-data' * 123
        for mode in ('w', 'w:gz'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as d:
                p = Path(d) / 'root.tar'
                options = {'compresslevel': 0} if mode == 'w:gz' else {}
                with tarfile.open(p, mode, format=tarfile.USTAR_FORMAT, **options) as t:
                    m = tarfile.TarInfo('worker')
                    m.size = len(payload)
                    t.addfile(m, io.BytesIO(payload))
                before = p.read_bytes()
                result = subprocess.run([sys.executable, Path(__file__).with_name('rk-tar-index.py'), p], capture_output=True)
                after = p.read_bytes()
                if mode != 'w':
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(before, after)
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                entry = 512 + 24
                size, sector = struct.unpack_from('<QQ', after, entry + 8)
                self.assertEqual(after[sector*512:sector*512+size], payload)
                self.assertEqual(after[entry+24:entry+56], hashlib.sha256(payload).digest())


if __name__ == '__main__':
    unittest.main()
