#!/usr/bin/env python3
"""Zero-cost HAL dispatch check (AGENTS.md invariant 2).

1. No `dyn Trait` in crates/hal outside tests/proofs, except the allowlist
   below (each with a reason: never on a hot path).
2. Every `#[inline]` pub HAL fn vanishes in the release image: it must not
   appear as an out-of-line procedure in the release PDB (built with
   line-tables-only debuginfo so procedures are named).

usage: scripts/check-zero-cost-hal.py [--pdb PATH] [--build]
  --build  builds boot-uefi --release with line tables into
           $CARGO_TARGET_DIR (default target/zero-cost) first.
Without --pdb/--build only check 1 runs.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAL = os.path.join(ROOT, "crates/hal/src")

# file:substring -> reason
DYN_ALLOW = {}

# fns marked #[inline] that may keep an out-of-line copy -> reason
INLINE_ALLOW = {}


def strip_tests(src):
    # drop `#[cfg(test)]`/`#[cfg(kani)]` modules (brace-matched)
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\((?:test|kani|[^\]]*kani[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))? )?mod \w+\s*\{", src):
        if m.start() < i:
            continue
        out.append(src[i:m.start()])
        depth, j = 1, m.end()
        while j < len(src) and depth:
            depth += {"{": 1, "}": -1}.get(src[j], 0)
            j += 1
        i = j
    out.append(src[i:])
    return "".join(out)


def hal_files():
    for dp, _, fs in os.walk(HAL):
        for f in sorted(fs):
            if f.endswith(".rs") and "proof" not in f and not f.endswith("_tests.rs"):
                yield os.path.join(dp, f)


def check_dyn():
    errs = []
    for p in hal_files():
        rel = os.path.relpath(p, ROOT)
        for n, ln in enumerate(strip_tests(open(p, encoding="utf-8").read()).splitlines(), 1):
            code = ln.split("//", 1)[0]
            if re.search(r"\bdyn\s+[A-Z]", code):
                if not any(rel.endswith(k.split(":")[0]) and k.split(":", 1)[1] in code for k in DYN_ALLOW):
                    errs.append(f"{rel}: dyn dispatch: {code.strip()}")
    return errs


def inline_fns():
    out = []
    for p in hal_files():
        mod = os.path.relpath(p, HAL)[:-3].replace(os.sep, "::")
        src = open(p, encoding="utf-8").read()
        for m in re.finditer(r"#\[inline(?:\(always\))?\]\s*(?:#\[[^\]]*\]\s*)*pub (?:const )?fn ([a-z_0-9]+)", src):
            out.append(f"hal::{mod}::{m.group(1)}")
    return out


def pdb_procs(pdb):
    txt = subprocess.run(["llvm-pdbutil", "dump", "-symbols", pdb], capture_output=True, text=True).stdout
    return set(re.findall(r"S_[GL]PROC32 \[size = \d+\] `([^`]*)`", txt))


def main():
    a = sys.argv[1:]
    pdb = a[a.index("--pdb") + 1] if "--pdb" in a else None
    if "--build" in a:
        tgt = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target/zero-cost"))
        env = dict(os.environ, CARGO_PROFILE_RELEASE_DEBUG="line-tables-only", CARGO_TARGET_DIR=tgt)
        subprocess.run(["rustup", "run", "stable", "cargo", "build", "--release", "-p", "boot-uefi",
                        "--target", "x86_64-unknown-uefi"], cwd=ROOT, env=env, check=True)
        pdb = os.path.join(tgt, "x86_64-unknown-uefi/release/boot_uefi.pdb")
    errs = check_dyn()
    if pdb:
        procs = pdb_procs(pdb)
        inl = inline_fns()
        kept = [f for f in inl if f not in INLINE_ALLOW and any(p == f or p.startswith(f + "<") for p in procs)]
        errs += [f"{f}: #[inline] but emitted out of line in the release image" for f in kept]
        print(f"zero-cost HAL: {len(inl)} #[inline] pub fns, {len(inl) - len(kept)} fully inlined, "
              f"{len(kept)} out of line; {len([p for p in procs if p.startswith('hal::')])} hal procs in image")
    for e in errs:
        print("FAIL", e)
    print("zero-cost HAL:", "FAIL" if errs else "ok")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
