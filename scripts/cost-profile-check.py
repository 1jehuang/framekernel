#!/usr/bin/env python3
"""Check the Lean hardware cost profiles (proofs/lean/RkProofs/RustCost.lean,
`def c8a : Prices` / `def c8i : Prices`) against measured `[cost]` serial logs.

usage: cost-profile-check.py --profile c8a|c8i [--tol 0.25] [--require] LOG...
       cost-profile-check.py --self-test

Each `[cost] TAG op=OP n=N ticks=T kind=v ...` line (kernel feature `cost`,
scripts/cost-run.sh; on AWS: the instance's EC2 serial console log) gives,
per op, the call count, exclusive TSC ticks and the HAL counters. The profile
predicts per-call ticks as

  entry + alloc*(frames+pt_pg) + zero*zero_pg + flush*(tlb_lpg+tlb_lfull+tlb_rpg+tlb_rfull)
        + copy*(cin_b+cout_b) + lock*locks + heap*allocs

(page-table reads/writes have no hardware counter and ride in `entry`). For
the hot ops (read, write, openat, mmap, munmap, mprotect, execve, fork) the
check passes when measured/predicted lies in [1/(1+tol), 1+tol], i.e. the
profile is a tolerance-tight model of that hardware. Default tolerance: 25%.

Fail-closed rules: the log must say which instance it came from
(`[cost-profile] instance=c8a.metal-24xl` / `c8i.metal...` line, or
RK_INSTANCE env); a log from a different instance, a virtualized one, or QEMU
is refused. With no matching log the result is UNVALIDATED (exit 0, or exit 3
with --require). Logs from scripts/aws-bench-summary.py runs ([workload]
lines) carry no per-op counters and are reported as unusable, not as a pass.
"""
import os
import re
import sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEAN = os.path.join(ROOT, "proofs/lean/RkProofs/RustCost.lean")
LINE = re.compile(r"\[cost\] (\S+) op=(\S+) n=(\d+) ticks=(\d+)(.*)")
INSTANCE = re.compile(r"\[cost-profile\] instance=(\S+)")
HOT = {"sys0": "read", "sys1": "write", "sys257": "openat", "sys9": "mmap", "sys11": "munmap",
       "sys10": "mprotect", "sys59": "execve", "fork": "fork", "exec": "exec"}
FIELDS = ["entry", "ptRead", "ptWrite", "alloc", "flush", "copy", "zero", "lock", "heap"]
INSTANCE_OF = {"c8a": "c8a.metal", "c8i": "c8i.metal"}


def load_profile(name, path=LEAN):
    src = open(path).read()
    m = re.search(r"def " + name + r" : Prices :=\s*\{([^}]*)\}", src)
    if not m:
        raise SystemExit(f"cost-profile: no `def {name} : Prices` in {path}")
    p = {k: int(v) for k, v in re.findall(r"(\w+) := (\d+)", m.group(1))}
    if sorted(p) != sorted(FIELDS):
        raise SystemExit(f"cost-profile: {name} fields {sorted(p)} != {sorted(FIELDS)}")
    return p


def predict(p, c):
    tlb = sum(c.get(k, 0) for k in ("tlb_lpg", "tlb_lfull", "tlb_rpg", "tlb_rfull"))
    return (p["entry"] + p["alloc"] * (c.get("frames", 0) + c.get("pt_pg", 0)) + p["zero"] * c.get("zero_pg", 0)
            + p["flush"] * tlb + p["copy"] * (c.get("cin_b", 0) + c.get("cout_b", 0))
            + p["lock"] * c.get("locks", 0) + p["heap"] * c.get("allocs", 0))


def parse(paths, want_instance):
    per = defaultdict(lambda: defaultdict(int))
    used, refused = [], []
    for path in paths:
        text = open(path, errors="replace").read().replace("\r", "")
        m = INSTANCE.search(text)
        inst = m.group(1) if m else os.environ.get("RK_INSTANCE", "")
        if not inst.startswith(want_instance):
            refused.append(f"{path}: instance '{inst or 'unknown'}' is not {want_instance}*")
            continue
        n_lines = 0
        for line in text.splitlines():
            m = LINE.search(line)
            if not m:
                continue
            _, op, n, ticks, rest = m.groups()
            if op not in HOT:
                continue
            n_lines += 1
            per[op]["n"] += int(n)
            per[op]["ticks"] += int(ticks)
            for k, v in re.findall(r"(\w+)=(\d+)", rest):
                per[op][k] += int(v)
        (used if n_lines else refused).append(path if n_lines else f"{path}: no [cost] lines for hot ops")
    return per, used, refused


def check(profile, per, tol):
    rows, ok = [], True
    for op, c in sorted(per.items()):
        n = c["n"]
        if n == 0:
            continue
        avg = {k: v / n for k, v in c.items() if k not in ("n", "ticks")}
        pred = predict(profile, avg)
        meas = c["ticks"] / n
        r = meas / pred if pred else float("inf")
        good = 1 / (1 + tol) <= r <= 1 + tol
        ok &= good
        rows.append(f"  {HOT[op]:8} n={n:<7} measured={meas:12.0f} predicted={pred:12.0f} ratio={r:6.2f} "
                    f"{'ok' if good else 'OUT OF TOLERANCE'}")
    return ok, rows


def self_test():
    p = {k: 0 for k in FIELDS}
    p.update(entry=100, flush=1000, lock=10, copy=1)
    good = "[cost-profile] instance=c8i.metal-48xl\n[cost] t op=sys11 n=2 ticks=2440 tlb_lpg=2 locks=4\n"
    bad = "[cost-profile] instance=c8i.metal-48xl\n[cost] t op=sys0 n=1 ticks=99999 cout_b=10\n"
    qemu = "[cost] t op=sys11 n=2 ticks=2440 tlb_lpg=2 locks=4\n"
    import tempfile
    d = tempfile.mkdtemp()
    paths = {}
    for k, v in (("good", good), ("bad", bad), ("qemu", qemu)):
        paths[k] = os.path.join(d, k)
        open(paths[k], "w").write(v)
    per, used, _ = parse([paths["good"]], "c8i.metal")
    assert used and check(p, per, 0.25)[0], "good log must pass"
    per, used, _ = parse([paths["bad"]], "c8i.metal")
    assert used and not check(p, per, 0.25)[0], "bad log must fail"
    env = os.environ.pop("RK_INSTANCE", None)
    per, used, refused = parse([paths["qemu"]], "c8i.metal")
    assert not used and refused, "log without instance tag must be refused"
    if env is not None:
        os.environ["RK_INSTANCE"] = env
    for name in ("c8a", "c8i"):
        load_profile(name)
    print("cost-profile: self-test ok")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()
    tol, require, name, logs = 0.25, False, None, []
    it = iter(argv)
    for a in it:
        if a == "--tol":
            tol = float(next(it))
        elif a == "--require":
            require = True
        elif a == "--profile":
            name = next(it)
        else:
            logs.append(a)
    if name not in INSTANCE_OF:
        print(__doc__, file=sys.stderr)
        return 2
    prof = load_profile(name)
    per, used, refused = parse(logs, INSTANCE_OF[name])
    for r in refused:
        print(f"cost-profile: skipped {r}")
    if not used:
        print(f"cost-profile: {name} UNVALIDATED: no {INSTANCE_OF[name]} [cost] log (profile is a seed estimate)")
        return 3 if require else 0
    ok, rows = check(prof, per, tol)
    print(f"cost-profile: {name} vs {len(used)} log(s), tolerance {tol:.0%}")
    print("\n".join(rows))
    print(f"cost-profile: {name} {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
