import io
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name('check-worker-cancel.py')))


class CancellationGate(unittest.TestCase):
    def setUp(self):
        self.rows = [f'{i},5,2000000005,0,matched,reaped' for i in range(100)]

    def check(self):
        return m['check'](io.StringIO('\n'.join([','.join(m['HEADER']), *self.rows])), 100)

    def test_inclusive_p99(self):
        self.rows[-1] = self.rows[-1].replace('2000000005', '2000000006')
        self.assertEqual(self.check(), m['LIMIT_NS'])
        self.rows[-2] = self.rows[-2].replace('2000000005', '2000000006')
        self.assertGreater(self.check(), m['LIMIT_NS'])

    def test_reject_failed_or_incomplete(self):
        for bad in ('99,5,6,1,matched,reaped', '99,5,6,0,lost,reaped',
                    '99,5,6,0,matched,timeout', '99,5,4,0,matched,reaped',
                    self.rows[0], '100,5,6,0,matched,reaped'):
            self.rows[-1] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check()
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_shuffled_receipts_keep_ids_and_percentile(self):
        # Completion order can differ from the launch IDs. A missing sample
        # must not be hidden by a duplicate elsewhere in the shuffled file.
        self.rows[0] = '0,5,3000000005,0,matched,reaped'
        self.rows = self.rows[1::2] + self.rows[::2]
        self.assertEqual(self.check(), m['LIMIT_NS'])
        self.rows[-1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, 'invalid index'):
            self.check()

    def test_cli_101_samples(self):
        # Rank 100 of 101: one slow success is allowed, two are not.
        # A failed cancellation is never an excludable slow success.
        rows = self.rows + ['100,5,2000000006,0,matched,reaped']
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'samples.csv'
            for row99, expected_rc, message in [
                (self.rows[99], 0, 'p99_ns=2000000000'),
                ('99,5,2000000006,0,matched,reaped', 1, 'p99_ns=2000000001'),
                ('99,5,2000000006,0,matched,timeout', 1, 'invalid cancellation evidence'),
            ]:
                rows[99] = row99
                path.write_text('\n'.join([','.join(m['HEADER']), *rows]), encoding='utf8')
                result = subprocess.run([sys.executable, str(Path(__file__).with_name('check-worker-cancel.py')),
                                         str(path), '--planned', '101'], capture_output=True, text=True)
                with self.subTest(row=row99):
                    self.assertEqual(result.returncode, expected_rc)
                    self.assertIn(message, result.stdout + result.stderr)

    def test_slowest_sample_still_requires_peer_and_reap(self):
        for live, peer, status in [(1, 'matched', 'reaped'), (0, 'lost', 'reaped'),
                                   (0, 'matched', 'timeout')]:
            self.rows[-1] = f'99,5,9000000005,{live},{peer},{status}'
            with self.subTest(live=live, peer=peer, status=status), self.assertRaisesRegex(
                    ValueError, 'cancellation or peer correctness failure'):
                self.check()


if __name__ == '__main__':
    unittest.main()
