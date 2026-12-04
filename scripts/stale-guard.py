#!/usr/bin/env python3
"""Refuse commits built from a stale tree that silently undo recent work.

usage: scripts/stale-guard.py BASE COMMIT_OR_TREE [--window N]
Exit 1 (and explain) if, for some file the change touches, it undoes a
recent commit R on BASE's history: the change deletes >= 3 non-trivial lines
that R added (and at least half of them) AND re-adds >= 3 lines that R
deleted. That is the signature of committing an old copy of
a file over newer work (9517e9e restored old tasks.rs over SMP work; 72ca6bd
restored the per-byte read_user_cstr over e25ab37). A real revert passes
with safe-push --allow-revert.
"""
import collections
import subprocess
import sys


def git(*a, ok=False):
    r = subprocess.run(["git", *a], capture_output=True, text=True, errors="replace")
    if r.returncode and not ok:
        sys.exit(f"stale-guard: git {' '.join(a)} failed: {r.stderr.strip()}")
    return r.stdout if r.returncode == 0 else None


def nontrivial(line):
    s = line.strip()
    return len(s) > 3 and s not in ("} else {", "return Ok(());", "Ok(())")


def lines(rev, path):
    out = git("show", f"{rev}:{path}", ok=True)
    return collections.Counter(l for l in (out or "").splitlines() if nontrivial(l))


def patch_lines(rev, path):
    add, dele = collections.Counter(), collections.Counter()
    out = git("show", "--format=", "--no-renames", "-U0", rev, "--", path)
    for l in out.splitlines():
        if l.startswith("+++") or l.startswith("---"):
            continue
        if l.startswith("+") and nontrivial(l[1:]):
            add[l[1:]] += 1
        elif l.startswith("-") and nontrivial(l[1:]):
            dele[l[1:]] += 1
    return add, dele


def main():
    args = sys.argv[1:]
    window = 150
    if "--window" in args:
        i = args.index("--window")
        window = int(args[i + 1])
        del args[i : i + 2]
    base, new = args
    files = git("diff", "--name-only", "--no-renames", base, new).split()
    hits = []
    for f in files:
        b, n = lines(base, f), lines(new, f)
        removed, added = b - n, n - b
        if not removed:
            continue
        recent = git("log", "--format=%h", f"-{window}", base, "--", f).split()
        for r in recent:
            if not git("rev-parse", "-q", "--verify", f"{r}^", ok=True):
                continue
            radd, rdel = patch_lines(r, f)
            undo_add = sum((radd & removed).values())
            undo_del = sum((rdel & added).values())
            # A stale copy both drops most of R's new lines and brings back
            # the lines R replaced; ordinary edits of recent code do not.
            if undo_del >= 3 and undo_add >= max(3, sum(radd.values()) // 2):
                subj = git("log", "-1", "--format=%s", r).strip()
                hits.append(
                    f"  {f}: undoes {r} ({subj[:70]}): drops {undo_add} of its added lines, "
                    f"restores {undo_del} of its deleted lines"
                )
                break
    # Pinned lines (scripts/stale-guard-pins.txt on BASE, "path<TAB>line"):
    # launch-critical lines a stale overwrite must never drop, even when the
    # heuristic above misses it (c079320 silently reverted c8a-combined.sh's
    # SPOT=0 budgeting). Remove a pin in the same commit to change it on purpose.
    pins = git("show", f"{base}:scripts/stale-guard-pins.txt", ok=True) or ""
    newpins = git("show", f"{new}:scripts/stale-guard-pins.txt", ok=True) or ""
    for pin in pins.splitlines():
        if not pin.strip() or pin.startswith("#") or "\t" not in pin:
            continue
        if pin not in newpins.splitlines():
            continue  # pin deliberately removed in this change
        path, want = pin.split("\t", 1)
        if path in files and want not in (git("show", f"{new}:{path}", ok=True) or ""):
            hits.append(f"  {path}: drops pinned line (scripts/stale-guard-pins.txt): {want[:90]}")
    if hits:
        print("REFUSING: change looks built from a stale tree (it undoes recent commits):")
        print("\n".join(hits))
        print("Rebase your edits onto origin/main (merge-file), or pass --allow-revert for a real revert.")
        sys.exit(1)


if __name__ == "__main__":
    main()
