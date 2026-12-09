import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest


class IndexInput(unittest.TestCase):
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
