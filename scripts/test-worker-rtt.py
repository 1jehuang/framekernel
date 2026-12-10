import io
import runpy
import unittest
from pathlib import Path

m = runpy.run_path(str(Path(__file__).with_name('check-worker-rtt.py')))


class WorkerRTT(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ','.join(m['HEADER']) + '\n' + ''.join(
            f'{a},{t},{c},{i},ok,{100 if a == "microvm" else 110}\n'
            for a in ('candidate', 'microvm') for t in m['TOOLS']
            for c in (1, 16) for i in range(1000))

    def test_inclusive_limit_and_nearest_rank(self):
        check = lambda text: m['check'](io.StringIO(text), 1000)
        self.assertTrue(all(r[-1] for r in check(self.data)))
        text = self.data
        for i in range(11):
            text = text.replace(f'candidate,edit,16,{i},ok,110\n', f'candidate,edit,16,{i},ok,111\n')
        self.assertEqual([r[:3] for r in check(text) if not r[-1]], [('edit', '16', 99)])

    def test_nearest_rank_1001_with_varying_baseline(self):
        rows = [','.join(m['HEADER'])]
        expected = []
        for tool_index, tool in enumerate(m['TOOLS']):
            for concurrency in (1, 16):
                offset = 100 * tool_index + concurrency
                for sample in range(1001):
                    # Increasing candidate times, decreasing baseline times.
                    rank = sample + 1
                    extra = int(concurrency == 16 and rank == 991)
                    rows.append(f'candidate,{tool},{concurrency},{sample},ok,{11 * (offset + rank) + extra}')
                    rows.append(f'microvm,{tool},{concurrency},{sample},ok,{10 * (offset + 1002 - rank)}')
                # For 1001 samples the one-based nearest ranks are 501 and 991.
                for percentile, rank in ((50, 501), (99, 991)):
                    over = concurrency == 16 and percentile == 99
                    expected.append((tool, str(concurrency), percentile,
                                     11 * (offset + rank) + int(over),
                                     10 * (offset + rank), not over))
        self.assertCountEqual(m['check'](io.StringIO('\n'.join(rows)), 1001), expected)

    def test_reject_bad_receipts(self):
        row = 'candidate,bash,1,0,ok,110\n'
        for replacement in ('', row+row, row.replace('ok', 'timeout'), row.replace('110', '0'), row.replace('bash', 'unknown')):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                m['check'](io.StringIO(self.data.replace(row, replacement)), 1000)
        with self.assertRaises(ValueError):
            m['check'](io.StringIO(self.data), 999)

    def test_baseline_is_matched_by_tool_and_concurrency(self):
        # Candidate latency stays fixed. A faster baseline in just one
        # stratum must fail both percentiles there and nowhere else.
        rows = self.data.splitlines()
        rows = [line.replace(',ok,100', ',ok,99')
                if line.startswith('microvm,read,16,') else line for line in rows]
        results = m['check'](io.StringIO('\n'.join(rows)), 1000)
        self.assertEqual([r for r in results if not r[-1]],
                         [('read', '16', p, 110, 99, False) for p in (50, 99)])


if __name__ == '__main__':
    unittest.main()
