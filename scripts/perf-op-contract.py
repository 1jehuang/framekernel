#!/usr/bin/env python3
"""Kernel perf rows: per-call op-count contracts on `[cost]` workload lines.

PROOF-COVERAGE "(2) Kernel guarantees" rows K-p1..K-p5 state, for each hot
path, which HAL effects it may perform per call (`hal::cost` counters printed
by `kernel::stats::report_cost`). The latency side of each row is the
`hal::cost_profile` op (`syscall_rtt` .. `poll_wake`), UNCALIBRATED until
`scripts/aws-metal-calibrate.sh` runs on .metal.

  perf-op-contract.py SERIAL.log...   check every [cost] row of the 5 ops
  perf-op-contract.py --self-test     contracts accept real rows, reject mutants

Exit 1 on any violation, 2 when no contracted op was found in the logs.
"""
import re
import sys

# op -> (row name, [(description, predicate(counts, n))])
ZERO = lambda *ks: (f"{'/'.join(ks)} == 0", lambda c, n: all(c.get(k, 0) == 0 for k in ks))
CONTRACTS = {
    "sys39": ("K-p1 syscall_rtt (getpid)", [
        ZERO("cr3", "ipi", "tlb_lpg", "tlb_lfull", "tlb_rpg", "tlb_rfull", "zero_pg",
             "frames", "pt_pg", "pf", "copies", "cin_b", "cout_b", "allocs"),
        ("locks <= 3 per call", lambda c, n: c.get("locks", 0) <= 3 * n),
    ]),
    "sys5": ("K-p2 fstat_fast", [
        ZERO("cr3", "ipi", "tlb_rpg", "tlb_rfull", "cin_b", "pt_pg"),
        # <= not ==: an EBADF/EFAULT fstat copies nothing out.
        ("at most one copy-out per call", lambda c, n: c.get("copies", 0) <= n),
        ("cout_b <= 144 (sizeof struct stat) per copy",
         lambda c, n: c.get("cout_b", 0) <= 144 * c.get("copies", 0)),
    ]),
    "fault": ("K-p3 page_fault", [
        # cr3 not contracted: a fatal fault switches away on SIGSEGV exit.
        ZERO("cin_b", "cout_b"),
        ("pf == n (one trap per fault)", lambda c, n: c.get("pf", 0) == n),
        ("pt_pg <= 3 per fault", lambda c, n: c.get("pt_pg", 0) <= 3 * n),
        # <= not ==: file-backed and CoW-copied frames are filled, not zeroed.
        ("zero_pg <= frames + pt_pg (no frame zeroed twice, K-b2)",
         lambda c, n: c.get("zero_pg", 0) <= c.get("frames", 0) + c.get("pt_pg", 0)),
    ]),
    "sys24": ("K-p4 ctx_switch (sched_yield)", [
        ("ipi <= 1 per call (one idle-CPU kick, C9)", lambda c, n: c.get("ipi", 0) <= n),
        # A switch may retire a deferred stale-root flush (tlb_retire).
        ("tlb_lfull <= 1 per call", lambda c, n: c.get("tlb_lfull", 0) <= n),
        ZERO("tlb_lpg", "tlb_rpg", "tlb_rfull", "zero_pg", "frames",
             "pt_pg", "pf", "copies", "cin_b", "cout_b"),
        ("cr3 <= 1 per call (switch to the peer only)", lambda c, n: c.get("cr3", 0) <= n),
    ]),
    "sys7": ("K-p5 poll_wake (poll)", [
        ZERO("zero_pg", "frames", "pt_pg", "pf"),
        ("cout_b <= cin_b (revents only for fds read)", lambda c, n: c.get("cout_b", 0) <= c.get("cin_b", 0)),
        # Readiness is a published atomic (pipe_wake::PipeCell): poll takes
        # no pipe lock. Runner rustc build: 6.4 spins/call (from the fd/run
        # queue locks), was 80/call in the pre-NONEMPTY sample below.
        ("spins <= 16 per call", lambda c, n: c.get("spins", 0) <= 16 * n),
    ]),
}

ROW = re.compile(r"\[cost\] (\S+) op=(\w+) n=(\d+) ticks=(\d+)((?: \w+=\d+)*)")


def check_line(line):
    m = ROW.search(line)
    if not m or m.group(2) not in CONTRACTS:
        return None
    tag, op, n = m.group(1), m.group(2), int(m.group(3))
    c = {k: int(v) for k, v in re.findall(r"(\w+)=(\d+)", m.group(5))}
    row, preds = CONTRACTS[op]
    bad = [d for d, p in preds if not p(c, n)]
    return (row, tag, op, n, bad)


def check(lines):
    seen, fails = set(), []
    for line in lines:
        r = check_line(line)
        if r is None:
            continue
        seen.add(r[2])
        if r[4]:
            fails.append(r)
    return seen, fails


REAL = """\
[cost] build op=sys39 n=17 ticks=28090 locks=51
[cost] build op=sys5 n=238 ticks=4301868 tlb_lpg=598 zero_pg=15 cout_b=34272 copies=238 frames=15 locks=7921 spins=25 allocs=2593
[cost] build op=fault n=32037 ticks=155688824 ipi=68 tlb_lpg=942 tlb_lfull=6 tlb_rpg=68 zero_pg=25142 pf=32037 pt_pg=853 frames=24289 locks=153374 spins=153 allocs=5017
[cost] build op=sys24 n=1 ticks=10614 locks=7 allocs=1
[cost] build op=sys7 n=16172 ticks=134072670 tlb_lfull=3 cin_b=258896 cout_b=258816 copies=32354 locks=212914 spins=103040 allocs=19636
"""

# One mutant per contract clause family: each must be rejected.
MUTANTS = [
    "[cost] m op=sys39 n=17 ticks=1 locks=51 allocs=1",          # getpid heap-allocates
    "[cost] m op=sys39 n=17 ticks=1 locks=52",                   # extra lock
    "[cost] m op=sys5 n=2 ticks=1 cout_b=576 copies=4",          # double copy-out
    "[cost] m op=sys5 n=2 ticks=1 cout_b=300 copies=2",          # oversized copy
    "[cost] m op=sys5 n=2 ticks=1 cout_b=288 copies=2 ipi=1",    # fstat shoots down
    "[cost] m op=fault n=2 ticks=1 pf=2 frames=2 zero_pg=3",     # double zero
    "[cost] m op=fault n=2 ticks=1 pf=2 pt_pg=7 frames=0 zero_pg=7",  # > 3 tables/fault
    "[cost] m op=sys24 n=1 ticks=1 cr3=2",                       # two switches
    "[cost] m op=sys24 n=1 ticks=1 ipi=2",                       # IPI storm
    "[cost] m op=sys24 n=1 ticks=1 frames=1 zero_pg=1",          # yield allocates
    "[cost] m op=sys7 n=1 ticks=1 cin_b=8 cout_b=16",            # writes past read fds
    "[cost] m op=sys7 n=1 ticks=1 cin_b=8 cout_b=8 pf=1",        # poll faults
    "[cost] m op=sys7 n=9518 ticks=1 cin_b=8 cout_b=8 spins=756607",  # poll spins (old sample)
]


def self_test():
    seen, fails = check(REAL.splitlines())
    assert seen == set(CONTRACTS), seen
    assert not fails, fails
    for m in MUTANTS:
        _, f = check([m])
        assert f, f"mutant accepted: {m}"
    print(f"perf-op-contract: self-test ok ({len(CONTRACTS)} contracts, {len(MUTANTS)} mutants rejected)")


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if len(argv) < 2:
        print(__doc__)
        return 2
    lines = []
    for p in argv[1:]:
        lines += open(p, errors="replace").read().splitlines()
    seen, fails = check(lines)
    for row, tag, op, n, bad in fails:
        print(f"perf-op-contract: VIOLATION {row} [{tag}] op={op} n={n}: {'; '.join(bad)}")
    if not seen:
        print("perf-op-contract: no contracted [cost] rows found (run with RK_COST=1)")
        return 2
    missing = sorted(set(CONTRACTS) - seen)
    print(f"perf-op-contract: {len(seen)}/{len(CONTRACTS)} ops seen, {len(fails)} violations"
          + (f", not exercised: {' '.join(missing)}" if missing else ""))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
