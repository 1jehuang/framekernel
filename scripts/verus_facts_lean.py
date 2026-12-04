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
    ("frame_spec.rs", "lemma_mapped_private_not_shareable"),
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


# ---- Composed tenant isolation (FormLang/RustIsolation.lean) ----
# (file, item, kind). kind: "sig" = attached verus_spec + signature (the
# proved statement), "def" = whole spec-fn definition (its meaning),
# "kani" = a #[kani::proof] harness, whole body. Each pinned lemma/fn must
# have a body free of `admit`/`assume`, live in a file that its Verus crate
# root includes by path, and that file must carry at least one mutant in
# scripts/verify-verus.sh (Kani: scripts/verify-lean-link.sh's kani list).
ISO_FACTS = [
    ("hal", "frame_spec.rs", "quiescent", "def"),
    ("hal", "frame_spec.rs", "lemma_tlb_ack", "sig"),
    ("hal", "pt_core.rs", "lemma_cross_root", "sig"),
    ("kernel", "quota_step.rs", "charge_spec", "def"),
    ("kernel", "quota_step.rs", "charge_step", "sig"),
    ("kernel", "quota_step.rs", "uncharge_step", "sig"),
    ("kernel", "quota_step.rs", "lemma_history", "sig"),
    ("kernel", "mount_path.rs", "under_spec", "def"),
    ("kernel", "mount_path.rs", "lemma_resolve_contained", "sig"),
    ("kernel", "mount_path.rs", "is_under_bytes", "sig"),
    ("kernel", "mount_path.rs", "is_normalized_bytes", "sig"),
    ("kernel", "rng_core.rs", "lemma_mix_injective", "sig"),
    ("kernel", "rng_core.rs", "lemma_never_converge", "sig"),
    ("kernel", "rng_core.rs", "reseed_mix", "sig"),
    ("hal", "coresched.rs", "inv", "def"),
    ("hal", "coresched.rs", "lemma_no_two_tenants", "sig"),
    ("hal", "coresched.rs", "lemma_every_execution", "sig"),
    ("hal", "coresched.rs", "core_claim", "sig"),
    ("hal", "tlb_ack.rs", "lemma_trace_acked_implies_flushed", "sig"),
    ("hal", "tlb_ack.rs", "blocks", "sig"),
    ("hal", "pcid_reuse.rs", "lemma_loaded_entries_current", "sig"),
    ("hal", "kpti_plan.rs", "in_span", "sig"),
    ("hal", "kpti_plan.rs", "stack_top_page", "sig"),
    ("hal", "dma_ledger.rs", "owns", "def"),
    ("hal", "dma_ledger.rs", "lemma_exclusive", "sig"),
    ("hal", "dma_ledger.rs", "grant", "sig"),
    ("hal", "dma_ledger.rs", "revoke", "sig"),
    ("hal", "idle_timer.rs", "idle_timer_plan", "sig"),
    ("kernel", "sigmail.rs", "prove_take_only_own_mail", "kani"),
]


def _strip_comments(src):
    return re.sub(r"//[^\n]*", "", src)


def _block_end(src, b):
    dep = 0
    for j in range(b, len(src)):
        dep += src[j] == "{"
        dep -= src[j] == "}"
        if dep == 0:
            return j
    raise Fail("unbalanced braces")


def _item(src, name, kind):
    src = _strip_comments(src)
    ms = list(re.finditer(r"\bfn\s+" + name + r"\b", src))
    if len(ms) != 1:
        raise Fail(f"verus fact {name}: found {len(ms)} definitions (want exactly 1)")
    m = ms[0]
    b = src.index("{", m.end())
    if re.search(r"\bproof\s+fn\s+" + name + r"\b", src):
        # proof fn clauses may contain braces (match/blocks): body opens a line
        b = src.index("\n{", m.end()) + 1
    j = _block_end(src, b)
    body = src[b:j + 1]
    scan = body + src[max(0, m.start() - 400):m.start()]
    if kind == "kani":
        # kani::assume only narrows the harness's symbolic inputs; it is pinned
        # verbatim in the statement so any added precondition is drift.
        scan = scan.replace("kani::assume(", "kani_input(")
    if re.search(r"\badmit\s*\(|\bassume\s*\(|external_body|assume_specification", scan):
        raise Fail(f"verus fact {name} is admitted/assumed/external, not proved")
    if kind == "def":
        return " ".join(src[m.start():j + 1].split())
    if kind == "kani":
        if "#[kani::proof]" not in src[max(0, m.start() - 200):m.start()]:
            raise Fail(f"{name} is not a #[kani::proof] harness")
        return " ".join(src[m.start():j + 1].split())
    a = src.rfind("verus_spec(", 0, m.start())
    spec = ""
    if a >= 0 and not re.search(r"\bfn\s", src[a:m.start()]):
        spec = src[a:m.start()]
        spec = re.sub(r"#\[inline\]|pub(\([a-z]+\))?\s|const\s", " ", spec)
    elif not re.search(r"\bproof\s+fn\s+" + name + r"\b", src):
        raise Fail(f"exec fn {name} lost its verus_spec")
    return " ".join((spec + " " + src[m.start():b]).split())


def generate_iso(hal_dir, kernel_dir, repo_root):
    dirs = {"hal": hal_dir, "kernel": kernel_dir}
    gate = open(os.path.join(repo_root, "scripts/verify-verus.sh")).read()
    lean_gate_p = os.path.join(repo_root, "scripts/verify-lean-link.sh")
    lean_gate = open(lean_gate_p).read() if os.path.exists(lean_gate_p) else ""
    out = ["/-- Verus/Kani statements composed by `RustIsolation` (pinned, extracted). -/",
           "def isolationFacts : List (String × String) := ["]
    for i, (crate, f, name, kind) in enumerate(ISO_FACTS):
        if kind == "kani":
            if f"kani:{f}:{name}" not in lean_gate:
                raise Fail(f"kani harness {f}::{name} has no mutant in verify-lean-link.sh")
        else:
            root = os.path.join(repo_root, "crates", crate, "verus", f)
            if not os.path.exists(root) or f"../src/{f}" not in open(root).read():
                raise Fail(f"crates/{crate}/verus/{f} (Verus crate root) missing or not including ../src/{f}")
            if f"crates/{crate}/verus/{f}|" not in gate:
                raise Fail(f"{f} has no mutant in scripts/verify-verus.sh")
        s = _item(open(os.path.join(dirs[crate], f)).read(), name, kind)
        s = s.replace("\\", "\\\\").replace('"', '\\"')
        out.append(f'  ("{f}::{name}", "{s}")' + ("," if i < len(ISO_FACTS) - 1 else ""))
    out.append("]")
    return "\n".join(out) + "\n"


PINNED_ISO = "scripts/isolation-facts.pinned"


def _main():
    """Self-contained drift gate for `RustIsolation.noninterference`: the
    statements it composes (`isolationFacts`) must equal the reviewed copy in
    scripts/isolation-facts.pinned (which form-lang's `isolation_facts_pinned`
    `rfl` also pins). No form-lang checkout needed, so it runs everywhere.
      --check  exit 1 on drift      --write  re-pin after re-checking the Lean proof"""
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hal = os.environ.get("HAL_SRC", os.path.join(root, "crates/hal/src"))
    ker = os.environ.get("KERNEL_SRC_DIR", os.path.join(root, "crates/kernel/src"))
    try:
        got = generate_iso(hal, ker, root)
    except (Fail, OSError) as e:
        print(f"isolation-facts: FAIL {e}", file=sys.stderr)
        return 2
    p = os.path.join(root, PINNED_ISO)
    if "--write" in sys.argv:
        open(p, "w").write(got)
        print(f"wrote {PINNED_ISO}")
        return 0
    if not os.path.exists(p) or open(p).read() != got:
        print(f"isolation-facts: DRIFT: a Verus/Kani fact composed by FormLang/RustIsolation.lean changed.\n"
              f"  Re-check the Lean theorem (scripts/verify-lean-link.sh), then rerun "
              f"scripts/verus_facts_lean.py --write and scripts/sidedoor-lean-extract.py --write.", file=sys.stderr)
        return 1
    print("isolation-facts: no drift")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
