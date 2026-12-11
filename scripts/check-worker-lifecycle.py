#!/usr/bin/env python3
"""Verdict for scripts/run-qemu-worker-lifecycle.sh serial logs.

Requires every round's FREEZE/FORK/ROLLBACK/DESTROY/LEAKS markers in order,
zero live snapshots after each round, a concurrent
two-worker phase (freeze one while the other runs, thaw a clone) whose
cpu.stat delta matches the summed active spin time, the PASS line and the kernel's
snap_xboot ok. `--strict` (the run script's default) also requires zero
stray zombies and MemFree, read after drop_caches, non-decreasing from round 2
on (round 1 warms caches). Without it leaks are only reported (bisecting).
`--selftest` checks the verdict rejects mutated logs."""
import re
import sys

ROUNDS = 4


def verdict(text, strict=False):
    lines = [l.strip() for l in text.replace("\r", "").splitlines()]
    errs = []
    if any("LIFECYCLE-FAIL" in l for l in lines):
        errs.append("fixture reported LIFECYCLE-FAIL")
    marks = [l for l in lines if l.startswith("LIFECYCLE-")]
    want = []
    for r in range(1, ROUNDS + 1):
        want += [f"LIFECYCLE-FREEZE round={r}", f"LIFECYCLE-FORK round={r} clones=2",
                 f"LIFECYCLE-ROLLBACK round={r}", f"LIFECYCLE-DESTROY round={r}",
                 f"LIFECYCLE-LEAKS round={r}"]
    want += ["LIFECYCLE-CONCURRENT", f"LIFECYCLE-LEAKS round={ROUNDS + 1}"]
    want.append(f"LIFECYCLE-PASS rounds={ROUNDS}")
    got = [re.sub(r" (live_snapshots|workers)=.*", "", m) for m in marks]
    if got != want:
        errs.append(f"marker sequence mismatch:\n got={got}\nwant={want}")
    mem, leaks = {}, []
    for m in marks:
        x = re.fullmatch(r"LIFECYCLE-LEAKS round=(\d+) live_snapshots=(\d+) memfree_kb=(\d+) stray_zombies=(\d+)", m)
        if x:
            if x.group(2) != "0":
                errs.append(f"round {x.group(1)}: {x.group(2)} live snapshots")
            mem[int(x.group(1))] = int(x.group(3))
            if x.group(4) != "0":
                leaks.append(f"round {x.group(1)}: {x.group(4)} stray zombies")
        elif m.startswith("LIFECYCLE-CONCURRENT"):
            c = re.fullmatch(r"LIFECYCLE-CONCURRENT workers=2 clones=1 active_us=(\d+) "
                             r"billed_us=(-?\d+) wall_us=(\d+) idle_us=(\d+)", m)
            if not c:
                errs.append(f"malformed concurrent line: {m}")
                continue
            active, billed, wall, idle = map(int, c.groups())
            # Billing == active time: the idle wait and the frozen worker
            # are not billed, both concurrent spinners are.
            if not 85 * active <= 100 * billed <= 130 * active:
                errs.append(f"concurrent billing {billed} us vs active {active} us")
            if wall < idle or billed > 2 * wall:
                errs.append(f"concurrent wall {wall} us inconsistent")
        elif m.startswith("LIFECYCLE-LEAKS"):
            errs.append(f"malformed leak line: {m}")
    for r in range(3, ROUNDS + 2):
        if r in mem and 2 in mem and mem[r] < mem[2]:
            leaks.append(f"round {r}: MemFree {mem[r]} kB < steady {mem[2]} kB (leak)")
    if strict:
        errs += leaks
    if "[rust-kernel] snap_xboot ok" not in lines:
        errs.append("kernel did not report snap_xboot ok")
    return errs, mem, leaks


def selftest():
    good = []
    for r in range(1, ROUNDS + 1):
        good += [f"LIFECYCLE-FREEZE round={r}", f"LIFECYCLE-FORK round={r} clones=2",
                 f"LIFECYCLE-ROLLBACK round={r}", f"LIFECYCLE-DESTROY round={r}",
                 f"LIFECYCLE-LEAKS round={r} live_snapshots=0 memfree_kb={9000 if r == 1 else 8000} stray_zombies=0"]
    good += ["LIFECYCLE-CONCURRENT workers=2 clones=1 active_us=750000 billed_us=760000 wall_us=700000 idle_us=200000",
             f"LIFECYCLE-LEAKS round={ROUNDS + 1} live_snapshots=0 memfree_kb=8000 stray_zombies=0"]
    good += [f"LIFECYCLE-PASS rounds={ROUNDS}", "[rust-kernel] snap_xboot ok"]
    base = "\n".join(good)
    assert verdict(base, True)[0] == [], verdict(base, True)[0]
    mutants = {
        "leak": base.replace("round=4 live_snapshots=0 memfree_kb=8000", "round=4 live_snapshots=0 memfree_kb=7996"),
        "stray zombie": base.replace("round=2 live_snapshots=0 memfree_kb=8000 stray_zombies=0", "round=2 live_snapshots=0 memfree_kb=8000 stray_zombies=6"),
        "live snapshot": base.replace("round=3 live_snapshots=0", "round=3 live_snapshots=1"),
        "missing rollback": base.replace("LIFECYCLE-ROLLBACK round=2\n", ""),
        "fail line": base + "\nLIFECYCLE-FAIL line=1",
        "no pass": base.replace("LIFECYCLE-PASS", "LIFECYCLE-PAS"),
        "kernel": base.replace("snap_xboot ok", "snap_xboot"),
        "idle billed": base.replace("billed_us=760000", "billed_us=990000"),
        "frozen worker unbilled": base.replace("billed_us=760000", "billed_us=500000"),
        "no concurrent phase": base.replace("LIFECYCLE-CONCURRENT", "LIFECYCLE-CONCURRENTX"),
        "concurrent leak": base.replace(f"round={ROUNDS + 1} live_snapshots=0 memfree_kb=8000",
                                        f"round={ROUNDS + 1} live_snapshots=0 memfree_kb=7000"),
        "concurrent snapshot": base.replace(f"round={ROUNDS + 1} live_snapshots=0", f"round={ROUNDS + 1} live_snapshots=1"),
    }
    for name, m in mutants.items():
        assert verdict(m, True)[0], f"mutant survived: {name}"
        print(f"check-worker-lifecycle: mutant KILLED: {name}")


def main():
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        return 0
    strict = "--strict" in sys.argv
    errs, mem, leaks = verdict(open(sys.argv[-1], errors="replace").read(), strict)
    if not strict:
        for l in leaks:
            print(f"check-worker-lifecycle: leak (not gated, LIFECYCLE_STRICT=0): {l}")
    for e in errs:
        print(f"check-worker-lifecycle: FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print(f"check-worker-lifecycle: PASS rounds={ROUNDS} memfree_kb={mem}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
