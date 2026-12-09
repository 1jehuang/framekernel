import runpy
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name('check-snap-samples.py')))


class SnapshotSamples(unittest.TestCase):
    def test_guest_setup_and_completion(self):
        ready = '[rk-snap] snap_4m ready git=1 rss_mb=8 samples=1'
        rows = [f'[rk-snap] snap_4m_{k} sample=0 rc=0 ns=12' for k in m['METRICS']]
        done = '[rk-snap] snap_4m done'
        check = lambda lines: m['check'](lines, [4], 1, 8)
        self.assertEqual(check([ready, *rows, done]), 5)
        for bad in ([*rows, ready, done], [ready, done, *rows], [ready, *rows],
                    [ready, ready, *rows, done], [ready, *rows, done, done],
                    [ready.replace('git=1', 'git=0'), *rows, done],
                    [ready.replace('rss_mb=8', 'rss_mb=4'), *rows, done],
                    [ready.replace('samples=1', 'samples=2'), *rows, done]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_rounds(self):
        rows = [f'[rk-snap] snap_{s}m_{k} sample={i} rc=0 ns=50\r\n'
                for s in (4, 8) for i in range(2) for k in m['METRICS']]
        check = lambda lines: m['check'](lines, [4, 8], 2)
        self.assertEqual(check(reversed(rows)), 20)
        self.assertEqual(check(['[rk-snap] snap_4m ready git=1 rss_mb=4 samples=2',
                                *rows, '[rk-snap] snap_4m kernel last_freeze_ns=50',
                                '[rk-snap] snap_4m done\r\n']), 20)
        for bad in (rows + ['[rk-snap] snap_4m done rc=1'], rows[1:], rows[1:] + rows[1:2], rows + rows[:1],
                    [rows[0].replace('rc=0', 'rc=1'), *rows[1:]],
                    [rows[0].replace('sample=0', 'sample=2'), *rows[1:]]):
            with self.assertRaises(ValueError):
                check(bad)


if __name__ == '__main__':
    unittest.main()
