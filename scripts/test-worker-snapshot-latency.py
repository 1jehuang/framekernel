import io
import runpy
import unittest
from pathlib import Path

gate = runpy.run_path(str(Path(__file__).with_name('check-worker-snapshot-latency.py')))
L = gate['LIMIT_NS']


def row(i, f=L, t=L):
    return f'{i},{1 << 30},0,{f},{f},{f+t},matched'


def check(rows, n=100):
    return gate['check'](io.StringIO('\n'.join([','.join(gate['HEADER']), *rows])), n)


class Receipts(unittest.TestCase):
    def test_independent_nearest_ranks(self):
        for f, t in [(L+1, L), (L, L+1)]:
            self.assertEqual(check([row(i) for i in range(99)] + [row(99, f, t)]), (L, L))
            self.assertEqual(check([row(i) for i in range(98)] + [row(i, f, t) for i in (98, 99)]), (f, t))

    def test_failures_even_in_tail(self):
        prefix = [row(i) for i in range(99)]
        for tail in [[], [row(98)], [row(100)], [row(99, 0)], [row(99, t=0)],
                     [row(99).replace('matched', 'timeout')], [row(99).replace(str(1 << 30), '1')]]:
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                check(prefix + tail)

    def test_101_samples_rank_100_not_99(self):
        # One high thaw time may fall above p99; two high freeze times cannot.
        rows = [row(i) for i in range(98)] + [row(98, L+1), row(99, L+2), row(100, t=L+3)]
        self.assertEqual(check(reversed(rows), 101), (L+1, L))


if __name__ == '__main__':
    unittest.main()
