"""Shared per-row statistics for the 4-way tables (bench-table.py, snap-table.py).

Every row gets n, p10/p50/p90 (linear interpolation between order statistics,
numpy's default) and a distribution-free 95% CI for the MEDIAN from binomial
order statistics: [x(k), x(n-k+1)] with the largest k such that
P(Binom(n, 1/2) < k) <= 0.025, so coverage is >= 95% exactly (no normality
assumption; n=7 gives [min, max] at 98.4%). n < 6 cannot reach 95%: CI '-'.
Rows with n below the required SAMPLES (default 30) are flagged.
"""
from math import comb


def pct(xs, q):
    s = sorted(xs)
    if not s:
        return None
    pos = (len(s) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def median_ci(xs, conf=0.95):
    """(lo, hi, coverage) or None if n is too small for the requested coverage."""
    s, n = sorted(xs), len(xs)
    alpha, k, cdf = (1 - conf) / 2, 0, 0.0
    # cdf = P(X <= j-1) for X ~ Binom(n, 1/2); grow k while P(X < k+1) <= alpha.
    while k < n // 2:
        nxt = cdf + comb(n, k) / 2**n
        if nxt > alpha:
            break
        cdf, k = nxt, k + 1
    if k == 0:
        return None
    return s[k - 1], s[n - k], 1 - 2 * cdf


def row(xs, want, fmt="{:.1f}"):
    """Cells: n, p10, p50, p90, CI95(median), flag."""
    n = len(xs)
    f = fmt.format
    ci = median_ci(xs) if n else None
    flag = f"n<{want}" if want and n < want else ""
    if n == 0:
        return ["0", "-", "-", "-", "-", flag]
    return [str(n), f(pct(xs, 0.1)), f(pct(xs, 0.5)), f(pct(xs, 0.9)),
            f"[{f(ci[0])}, {f(ci[1])}]" if ci else "- (n<6)", flag]


HEADER = ["n", "p10", "p50", "p90", "95% CI (median)", "flag"]
NOTE = ("p10/p50/p90: linear-interpolated percentiles. 95% CI: distribution-free CI of "
        "the median from binomial order statistics (coverage >= 95%; n=7 -> [min, max], "
        "98.4%). flag n<SAMPLES: fewer samples than required (short run or TTL kill).")
