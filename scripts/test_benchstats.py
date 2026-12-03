#!/usr/bin/env python3
"""Self-test for benchstats.py (run: python3 scripts/test_benchstats.py)."""
import os
import random
import statistics as st
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import benchstats as b  # noqa: E402

# Percentiles: linear interpolation == statistics.quantiles(method="inclusive").
random.seed(1)
for n in (2, 7, 30, 101):
    xs = [random.lognormvariate(0, 1) for _ in range(n)]
    q = st.quantiles(xs, n=10, method="inclusive")
    assert abs(b.pct(xs, 0.1) - q[0]) < 1e-12 and abs(b.pct(xs, 0.9) - q[8]) < 1e-12
    assert abs(b.pct(xs, 0.5) - st.median(xs)) < 1e-12
# Median CI order statistics vs published binomial tables (1-based ranks).
assert b.median_ci(list(range(1, 6))) is None
assert b.median_ci(list(range(1, 7)))[:2] == (1, 6)
assert b.median_ci(list(range(1, 8)))[:2] == (1, 7)
assert abs(b.median_ci(list(range(1, 8)))[2] - 0.984375) < 1e-9
assert b.median_ci(list(range(1, 31)))[:2] == (10, 21)
assert b.median_ci(list(range(1, 101)))[:2] == (40, 61)
for n in range(6, 200):
    assert b.median_ci(list(range(n)))[2] >= 0.95
# Coverage simulation (n=30): the CI contains the true median >= ~95% of the time.
hit = sum(lo <= 0 <= hi for lo, hi, _ in (b.median_ci([random.gauss(0, 1) for _ in range(30)]) for _ in range(4000)))
assert hit / 4000 > 0.94, hit
assert b.row([1.0] * 7, 30)[-1] == "n<30" and b.row([1.0] * 30, 30)[-1] == ""
print("benchstats: PASS")
