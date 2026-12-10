import io
import runpy
import subprocess
import sys
from pathlib import Path
import unittest

GATE = runpy.run_path(str(Path(__file__).with_name('check-worker-boot.py')))


def receipt(times):
    return [[i, 10, 15, 15 + t, 18 + t, 'matched'] for i, t in enumerate(times)]


def evaluate(rows, planned=100):
    lines = [','.join(GATE['HEADER'])] + [','.join(map(str, row)) for row in rows]
    return GATE['check'](io.StringIO('\n'.join(lines)), planned)


class ColdBoot(unittest.TestCase):
    def test_budget_edges(self):
        times = [100_000_000] * 50 + [250_000_000] * 49 + [900_000_000]
        stats = evaluate(receipt(times)[::-1])
        self.assertEqual(stats, [(5, 5), (100_000_000, 250_000_000), (3, 3), (100_000_008, 250_000_008)])
        self.assertTrue(GATE['meets_budget'](stats))
        for index in (49, 98):
            slower = times.copy()
            slower[index] += 1
            self.assertFalse(GATE['meets_budget'](evaluate(receipt(slower))))

    def test_total_uses_matched_boots(self):
        rows = receipt([1] * 100)
        for i, row in enumerate(rows):
            row[1:5] = [0, 90, 91, 91] if i < 50 else [0, 0, 1, 91]
        self.assertEqual(evaluate(rows), [(0, 90), (1, 1), (0, 90), (91, 91)])

    def test_101_boots_use_ranks_51_and_100(self):
        for times, expected in [
            ([100_000_000] * 50 + [100_000_001] * 51, (100_000_001, 100_000_001)),
            ([100_000_000] * 99 + [250_000_001] * 2, (100_000_000, 250_000_001)),
        ]:
            with self.subTest(expected=expected):
                stats = evaluate(receipt(times)[::-1], planned=101)
                self.assertEqual(stats[1], expected)
                self.assertFalse(GATE['meets_budget'](stats))

    def test_budget_only_applies_between_handoff_and_ready(self):
        rows = receipt([100_000_000] * 100)
        for row in rows:
            row[1:5] = [0, 2_000_000_000, 2_100_000_000, 5_100_000_000]
        stats = evaluate(rows)
        self.assertEqual([pair[1] for pair in stats],
                         [2_000_000_000, 100_000_000, 3_000_000_000, 5_100_000_000])
        self.assertTrue(GATE['meets_budget'](stats))

    def test_incomplete_or_invalid(self):
        rows = receipt([1] * 100)
        for bad in [rows[:-1], rows + [rows[0]], rows[:-1] + [rows[0]]]:
            with self.assertRaises(ValueError): evaluate(bad)
        for field, value in [(0,100), (1,16), (3,15), (4,14), (5,'timeout')]:
            bad = [r.copy() for r in rows]
            bad[-1][field] = value
            with self.assertRaises(ValueError): evaluate(bad)
        with self.assertRaises(ValueError): evaluate(rows[:99], 99)


class ColdBootCLI(unittest.TestCase):
    def run_receipt(self, rows):
        payload = '\n'.join([','.join(GATE['HEADER']), *rows]) + '\n'
        return subprocess.run(
            [sys.executable, Path(__file__).with_name('check-worker-boot.py'), '-', '--planned', '100'],
            input=payload, text=True, capture_output=True, check=False,
        )

    def setUp(self):
        self.rows = [','.join(map(str, row)) for row in receipt(range(1, 101))]

    def test_intact_prints_four_percentiles(self):
        result = self.run_receipt(self.rows)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [
            'provision_to_handoff: p50_ns=5 p99_ns=5',
            'handoff_to_ready: p50_ns=50 p99_ns=99',
            'ready_to_result: p50_ns=3 p99_ns=3',
            'provision_to_result: p50_ns=58 p99_ns=107',
        ])

    def test_invalid_prints_no_percentiles(self):
        for reason, tail in [
            ('malformed CSV', ['99,10,15,115,118,"matched']),
            ('missing result timestamp', ['99,10,15,115,,matched']),
            ('missing sample', []),
        ]:
            with self.subTest(reason=reason):
                result = self.run_receipt(self.rows[:-1] + tail)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, '')
                self.assertIn('invalid cold boot evidence:', result.stderr)
                self.assertNotRegex(result.stderr, r'p(?:50|99)_ns=')


if __name__ == '__main__':
    unittest.main()
