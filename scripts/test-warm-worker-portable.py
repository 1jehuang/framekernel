import runpy
import unittest
from pathlib import Path


accepted = runpy.run_path(str(Path(__file__).with_name('check-warm-worker-portable.py')))['accepted']
success = '''LIVE-RPC controller=120 id=1 ok
LIVE-FREEZE controller=120 snapshot=1
LIVE-REAP original=3000
PORTABLE-EXPORT sealed_bytes=18214353
PORTABLE-IMPORT handle=2 errno=0
PORTABLE-DROP source=1 thaw_handle=2
LIVE-FREEZE controller=121 snapshot=0
LIVE-RPC controller=121 id=2 ok
LIVE-RESTORED worker=3000 original=3000
PORTABLE-PASS'''


class PortableReceipt(unittest.TestCase):
    def test_synthetic_success(self):
        self.assertTrue(accepted(success))

    def test_refusals_and_contradictions(self):
        for old, new in [
            ('handle=2 errno=0', 'handle=-1 errno=22'),
            ('PORTABLE-IMPORT handle=2 errno=0\n', ''),
            ('sealed_bytes=18214353', 'errno=22'),
            ('sealed_bytes=18214353', 'sealed_bytes=268435457'),
            ('thaw_handle=2', 'thaw_handle=1'),
            ('id=2 ok', 'id=1 ok'),
            ('handle=2', 'handle=1'),
            ('FREEZE controller=120', 'FREEZE controller=121'),
            ('PORTABLE-PASS', 'PORTABLE-PASS\nPORTABLE-PASS'),
        ]:
            with self.subTest(new=new):
                self.assertFalse(accepted(success.replace(old, new)))


if __name__ == '__main__':
    unittest.main()
