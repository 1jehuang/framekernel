import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name('check-live-worker-thaw.py')))['check']
rows = '''LIVE-RPC controller=120 id=1 ok
LIVE-FREEZE controller=120 snapshot=1
LIVE-REAP original=3000
LIVE-FREEZE controller=120 snapshot=0
LIVE-RPC controller=120 id=2 ok
LIVE-RESTORED worker=3000 original=3000
LIVE-WORKER-PASS original=3000 restored_controller=3001'''.splitlines()


class Transcript(unittest.TestCase):
    def test_complete(self):
        check(rows)

    def test_missing_reordered_or_mismatched(self):
        for i in range(len(rows)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                check(rows[:i] + rows[i+1:])
        for bad in (rows[:2] + rows[3:5] + rows[2:3] + rows[5:],
                    rows[:4] + ['LIVE-RPC-NO-RESULT id=2 eof=1 error=0'] + rows[5:],
                    rows[:5] + [rows[5].replace('original=3000', 'original=41')] + rows[6:],
                    rows + rows[-1:]):
            with self.assertRaises(ValueError):
                check(bad)


if __name__ == '__main__':
    unittest.main()
