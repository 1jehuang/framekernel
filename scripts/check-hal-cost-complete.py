#!/usr/bin/env python3
"""HAL cost-completeness gate.

Enumerates the kernel -> HAL call surface (every `pub fn` in crates/hal that
crates/kernel references) and requires each one to carry a cost contract in
docs/hal-cost-manifest.txt:

    module::fn = harness_name          # Kani/Verus harness with counted bound
    module::fn = EXEMPT: reason        # justified exemption (no hot-path cost)
    module::fn = OPEN                  # known uncovered (ratchet baseline)

Fails when:
  * a called fn is missing from the manifest (new surface needs a contract),
  * a named harness does not exist in crates/hal (proof must be real),
  * an EXEMPT line has no reason.
OPEN entries are allowed (ratchet) but counted against the coverage %.
`--strict` also fails on OPEN.  Prints coverage = (proved + exempt) / total.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAL = os.path.join(ROOT, "crates/hal/src")
KERNEL = os.path.join(ROOT, "crates/kernel/src")
MANIFEST = os.path.join(ROOT, "docs/hal-cost-manifest.txt")


def rs_files(d):
    for dp, _, fs in os.walk(d):
        for f in fs:
            if f.endswith(".rs"):
                yield os.path.join(dp, f)


def hal_pub_fns():
    out = set()
    for p in rs_files(HAL):
        mod = os.path.relpath(p, HAL)[:-3].replace(os.sep, "::")
        if mod.endswith("::mod"):
            mod = mod[:-5]
        if mod == "lib":
            mod = ""
        src = open(p, encoding="utf-8").read()
        # top-level `pub fn` only (4-space-indented ones are inside impls/mods)
        for m in re.finditer(r"^pub (?:const )?(?:unsafe )?fn ([a-z_][a-z0-9_]*)", src, re.M):
            out.add((mod, m.group(1)))
    return out


def kernel_refs(fns):
    text = "\n".join(open(p, encoding="utf-8").read() for p in rs_files(KERNEL))
    imported = set()
    for m in re.finditer(r"use hal::([a-z_0-9:]+)::\{([^}]*)\}", text):
        for n in m.group(2).split(","):
            imported.add((m.group(1), n.strip().split(" as ")[0]))
    for m in re.finditer(r"use hal::([a-z_0-9:]+)::([a-z_][a-z0-9_]*);", text):
        imported.add((m.group(1), m.group(2)))
    used = set()
    for mod, name in fns:
        leaf = mod.split("::")[-1] if mod else "hal"
        pat = rf"\b{re.escape(leaf)}::{name}\b" if mod else rf"\bhal::{name}\b"
        if re.search(pat, text) or ((mod, name) in imported and re.search(rf"\b{name}\s*\(", text)):
            used.add(f"{mod}::{name}" if mod else name)
    return used


def harnesses():
    hs = set()
    for p in rs_files(HAL):
        src = open(p, encoding="utf-8").read()
        for m in re.finditer(r"#\[kani::proof[^\]]*\][^{]*?fn ([a-z_0-9]+)", src, re.S):
            hs.add(m.group(1))
    vdir = os.path.join(ROOT, "verus")
    if os.path.isdir(vdir):
        for p in rs_files(vdir):
            for m in re.finditer(r"proof fn ([a-z_0-9]+)", open(p, encoding="utf-8").read()):
                hs.add(m.group(1))
    # Qualified Verus exec contracts: only direct production modules of a
    # verified HAL root, and only functions with their own ensures clause.
    for root in rs_files(os.path.join(ROOT, "crates/hal/verus")):
        for path in re.findall(r'#\[path = "(\.\./src/\w+\.rs)"\]', open(root).read()):
            src = open(os.path.join(os.path.dirname(root), path)).read()
            for name in re.findall(
                r'#\[cfg_attr\(verus_keep_ghost, verus_spec\((?:(?!\)\)\]).)*?\bensures\b'
                r'(?:(?!\)\)\]).)*?\)\)\]\s*(?:pub(?:\(crate\))?\s+)?fn (cost_\w+)', src, re.S
            ):
                hs.add(f'verus:{os.path.basename(path)[:-3]}::{name}')
    return hs


def main():
    strict = "--strict" in sys.argv
    write_baseline = "--write-baseline" in sys.argv
    surface = kernel_refs(hal_pub_fns())
    man = {}
    if os.path.exists(MANIFEST):
        for ln in open(MANIFEST, encoding="utf-8"):
            ln = ln.split("#", 1)[0].strip() if not ln.lstrip().startswith("#") else ""
            if "=" in ln:
                k, v = (x.strip() for x in ln.split("=", 1))
                man[k] = v
    if write_baseline:
        with open(MANIFEST, "a", encoding="utf-8") as f:
            for k in sorted(surface - set(man)):
                f.write(f"{k} = OPEN\n")
        print(f"appended {len(surface - set(man))} OPEN entries")
        return 0
    hs = harnesses()
    errs, proved, exempt, open_ = [], [], [], []
    for k in sorted(surface):
        v = man.get(k)
        if v is None:
            errs.append(f"{k}: called by kernel, no cost contract in docs/hal-cost-manifest.txt")
        elif v == "OPEN":
            open_.append(k)
        elif v.startswith("EXEMPT"):
            if len(v.split(":", 1)[-1].strip()) < 8:
                errs.append(f"{k}: EXEMPT needs a justification")
            exempt.append(k)
        else:
            missing = [h for h in v.split(",") if h.strip() not in hs]
            if missing:
                errs.append(f"{k}: harness {missing} not found in crates/hal")
            proved.append(k)
    if strict:
        errs += [f"{k}: OPEN" for k in open_]
    n = len(surface) or 1
    print(
        f"hal cost-completeness: {len(surface)} kernel->HAL fns, proved {len(proved)}, "
        f"exempt {len(exempt)}, open {len(open_)}, coverage {100 * (len(proved) + len(exempt)) / n:.1f}%"
    )
    for e in errs:
        print("FAIL", e)
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
