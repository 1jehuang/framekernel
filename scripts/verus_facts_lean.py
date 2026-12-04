#!/usr/bin/env python3
"""Pin the Verus lemma statements that RustAddrSpace.lean's step preconditions
mirror. Emits `verusFacts : List (String × String)` (lemma, normalized
requires/ensures). Any change to a pinned statement, a missing lemma, or a file
no longer verified by scripts/verify-verus.sh drifts the generated Lean, so the
Lean model must be re-reviewed. Fails closed."""
import os
import re

FACTS = [
    ("frame_spec.rs", "lemma_alloc"),
    ("frame_spec.rs", "lemma_free_private"),
    ("frame_spec.rs", "lemma_share"),
    ("pt_core.rs", "lemma_cross_root"),
    ("pt_core.rs", "soft_bits_admitted"),
]
ROOTS = {"frame_spec.rs": "crates/hal/verus/frame_spec.rs", "pt_core.rs": "crates/hal/verus/pt_core.rs"}


class Fail(Exception):
    pass


def _stmt(src, name):
    src = re.sub(r"//[^\n]*", "", src)
    m = re.search(r"\bfn\s+" + name + r"\b", src)
    if not m:
        raise Fail(f"verus fact {name} not found")
    if name == "soft_bits_admitted":
        a = src.rfind("verus_spec(", 0, m.start())
        if a < 0:
            raise Fail("soft_bits_admitted lost its verus_spec")
        spec = src[a:m.start()]
        b = src.index("{", m.end())
        dep = 0
        for j in range(b, len(src)):
            dep += src[j] == "{"
            dep -= src[j] == "}"
            if dep == 0:
                break
        return " ".join((spec + " BODY " + src[b:j + 1]).split())
    body = src.index("{", m.end())
    return " ".join(src[m.start():body].split())


def generate(hal_dir, repo_root):
    out = ["/-- Verus lemma statements mirrored by `RustAddrSpace.Step` (pinned, extracted). -/",
           "def verusFacts : List (String × String) := ["]
    for i, (f, name) in enumerate(FACTS):
        root = os.path.join(repo_root, ROOTS[f])
        if not os.path.exists(root) or f"../src/{f}" not in open(root).read():
            raise Fail(f"{ROOTS[f]} (Verus crate root for {f}) missing")
        s = _stmt(open(os.path.join(hal_dir, f)).read(), name)
        s = s.replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'  ("{f}::{name}", "{s}")' + ("," if i < len(FACTS) - 1 else ""))
    out.append("]")
    return "\n".join(out) + "\n"
