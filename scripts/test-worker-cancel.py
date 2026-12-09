import io
import runpy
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


if __name__ == '__main__':
    unittest.main()
