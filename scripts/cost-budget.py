#!/usr/bin/env python3
"""Per-op cost budgets: fail when an op does more HAL work per call than its budget.

usage: cost-budget.py check BUDGETS LOG [LOG...]
       cost-budget.py seed  BUDGETS LOG [LOG...] [--margin 1.25]

BUDGETS lines: `<workload-tag> <op> <metric> <max-per-call>`; `#` comments.
Metrics are the `[cost]` kinds (hal::cost::NAMES) plus `ticks` (exclusive
TSC per call; retired instructions under QEMU `-icount shift=0`). Per-call
values are totals / calls for that workload tag, so the gate is independent
of how often a workload happens to call an op. `seed` writes current values
times the margin (plus a small absolute slack) for every metric observed;
tighten by editing the file as fixes land (never loosen silently: a raised
budget is a reviewed diff).
"""
import re
import sys
from collections import defaultdict

LINE = re.compile(r"\[cost\] (\S+) op=(\S+) n=(\d+) ticks=(\d+)(.*)")
# Absolute slack per metric so ops at ~0 do not fail on a single extra event.
SLACK = {"ticks": 2000, "cin_b": 64, "cout_b": 64}


def load(logs):
    per = defaultdict(lambda: defaultdict(int))
    seen = set()
    for path in logs:
        with open(path, "rb") as f:
            data = f.read()
        # Runners copy the same serial log under two names; count it once.
        if hash(data) in seen:
            continue
        seen.add(hash(data))
        if True:
            for raw in data.splitlines():
                m = LINE.search(raw.decode("utf-8", "replace").replace("\r", ""))
                if not m:
                    continue
                tag, op, n, ticks, rest = m.groups()
                d = per[(tag, op)]
                d["n"] += int(n)
                d["ticks"] += int(ticks)
                for kv in rest.split():
                    k, v = kv.split("=", 1)
                    d[k] += int(v)
    out = {}
    for key, d in per.items():
        n = max(d["n"], 1)
        out[key] = {k: v / n for k, v in d.items() if k != "n"}
        out[key]["_n"] = d["n"]
    return out


def read_budgets(path):
    b = {}
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                tag, op, metric, v = line.split()
                b[(tag, op, metric)] = float(v)
    return b


def main(argv):
    if len(argv) < 3 or argv[0] not in ("check", "seed"):
        print(__doc__, file=sys.stderr)
        return 2
    mode, budgets, rest = argv[0], argv[1], argv[2:]
    margin = 1.25
    if "--margin" in rest:
        i = rest.index("--margin")
        margin = float(rest[i + 1])
        rest = rest[:i] + rest[i + 2:]
    obs = load(rest)
    if not obs:
        print("cost-budget: no [cost] lines in " + " ".join(rest), file=sys.stderr)
        return 1
    if mode == "seed":
        with open(budgets, "w") as f:
            f.write("# Per-call HAL cost budgets (scripts/cost-budget.sh). Seeded from\n")
            f.write(f"# current counts x {margin} + slack; tighten as fixes land.\n")
            f.write("# <workload-tag> <op> <metric> <max-per-call>\n")
            for (tag, op), d in sorted(obs.items()):
                for k, v in sorted(d.items()):
                    if k.startswith("_"):
                        continue
                    lim = v * margin + SLACK.get(k, 1)
                    f.write(f"{tag} {op} {k} {lim:.1f}\n")
        print(f"cost-budget: seeded {budgets} from {len(obs)} (workload, op) rows")
        return 0
    b = read_budgets(budgets)
    fails, checked, unbudgeted = [], 0, []
    for (tag, op), d in sorted(obs.items()):
        for k, v in d.items():
            if k.startswith("_"):
                continue
            lim = b.get((tag, op, k))
            if lim is None:
                if v > SLACK.get(k, 1):
                    unbudgeted.append(f"{tag} {op} {k}={v:.1f}")
                continue
            checked += 1
            if v > lim:
                fails.append(f"OVER {tag} {op} {k}: {v:.1f}/call > budget {lim:.1f} (n={d['_n']})")
    # Budgeted rows that improved a lot: suggest tightening.
    tighten = []
    for (tag, op, k), lim in sorted(b.items()):
        v = obs.get((tag, op), {}).get(k)
        if v is not None and lim > SLACK.get(k, 1) * 4 and v < lim / 2:
            tighten.append(f"{tag} {op} {k}: {v:.1f}/call, budget {lim:.1f}")
    for t in tighten[:20]:
        print("cost-budget: tighten? " + t)
    for u in unbudgeted[:20]:
        print("cost-budget: no budget for " + u)
    for f_ in fails:
        print("cost-budget: " + f_)
    print(f"cost-budget: {checked} budgets checked, {len(fails)} over, "
          f"{len(unbudgeted)} unbudgeted metrics, {len(tighten)} tighten candidates")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
