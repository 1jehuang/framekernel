import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class Timing(unittest.TestCase):
    def test_receipt_requires_ordered_markers_and_guest_success(self):
        ready = 'WORKER-XBOOT-READY'
        reply = 'LIVE-RPC controller=120 id=2 ok'
        wrapper = Path(__file__).with_name('time-worker-xboot.py')
        for events, rc, valid in [([ready, reply], 33, True), ([ready, reply], 35, False),
                                  ([ready, reply], 0, False), ([ready], 33, False),
                                  ([reply, ready], 33, False), ([ready, ready, reply], 33, False),
                                  ([ready, reply, reply], 33, False)]:
            with self.subTest(events=events, rc=rc), tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / 'elapsed_ns'
                child = f'print({chr(10).join(events)!r}); raise SystemExit({rc})'
                p = subprocess.run([sys.executable, wrapper, out, sys.executable, '-c', child],
                                   capture_output=True, timeout=10)
                self.assertEqual(p.returncode == 33, valid)
                self.assertEqual(out.exists(), valid)
                if valid:
                    self.assertGreater(int(out.read_text()), 0)


if __name__ == '__main__':
    unittest.main()
