#!/usr/bin/env python3
"""Extract the pure contract core of crates/kernel/src/sidedoor.rs to Lean.

Output: proofs/lean/RkProofs/RustSidedoorGen.lean (namespace FormLang.RustGen),
consumed by FormLang/RustLink.lean, which instantiates the form-lang two-tier
kernel (Tenancy.KParams) with it and proves the Lean hypotheses for the Rust
definitions.

Why a purpose-built extractor and not Aeneas/Charon or Verus: see
docs/LEAN-RUST-LINK.md. In short: the side-door contract core is a tiny
first-order subset (u64 cost vectors, a match over LinuxOp, counted while
loops of Mapper calls, a boolean check, a struct update), Charon/Aeneas need a
pinned nightly + OCaml toolchain build on every runner and would emit the whole
module (traits, Result plumbing, SandboxRng) into a monadic Lean encoding that
does not match form-lang's `Prog`/`Cost` calculus, and Verus would give a
second proof in a second logic, not a Lean statement.

The translator is deliberately strict: it accepts only the exact syntactic
shapes listed below and exits non-zero on anything else, so a semantic change
in Rust either regenerates identical-shape Lean (and the Lean proofs re-check
it) or breaks the extraction (and the gate fails). Functions mirrored by hand
in RustLink.lean (not translated) are pinned by a SHA-256 of their source;
any edit fails the gate until the mirror is re-reviewed and the pin bumped.

Usage:
  scripts/sidedoor-lean-extract.py --write   # regenerate
  scripts/sidedoor-lean-extract.py --check   # exit 1 on drift (CI)
"""
import argparse
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.environ.get("SIDEDOOR_SRC", os.path.join(ROOT, "crates/kernel/src/sidedoor.rs"))
RK_LEAN = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "proofs/lean/RkProofs")
OUT = os.environ.get("SIDEDOOR_LEAN_OUT", os.path.join(RK_LEAN, "RustSidedoorGen.lean"))
OPS_OUT = os.path.join(os.path.dirname(OUT), "RustSidedoorOps.lean")
HAL_OUT = os.path.join(os.path.dirname(OUT), "RustHalCostGen.lean")
SD_HAL = os.environ.get("SIDEDOOR_HAL_SRC", os.path.join(os.path.dirname(SRC), "sidedoor_hal.rs"))
HAL_DIR = os.environ.get("HAL_SRC", os.path.join(ROOT, "crates/hal/src"))
KERNEL_DIR = os.environ.get("KERNEL_SRC_DIR", os.path.dirname(SRC))

# Hand-mirrored in FormLang/RustLink.lean. Bump a pin only after re-reading the
# Rust function and the Lean mirror side by side.
# Rust functions mirrored by hand in Lean (none since the statement-level
# translator, scripts/sidedoor_ops_lean.py, extracts every side-door op).
PINS = {}
PIN_FILE = os.environ.get("SIDEDOOR_PINS", os.path.join(ROOT, "scripts/sidedoor-lean-pins.txt"))

FIELDS = ["pt_reads", "pt_writes", "allocs", "tlb_flushes", "bytes_copied", "frames_zeroed"]
RES = ["ptRead", "ptWrite", "alloc", "flush", "copy", "zero"]
CALLS = {
    "map_4k": "map4k",
    "unmap_4k": "unmap4k",
    "protect_4k": "protect4k",
    "fresh_frame": "freshFrame",
    "flush": "flush",
    "copy_bytes": "copyBytes",
    "switch_root": "switchRoot",
}


def die(msg):
    print(f"sidedoor-lean-extract: {msg}", file=sys.stderr)
    sys.exit(2)


def strip_comments(s):
    return re.sub(r"//[^\n]*", "", s)


def block_after(src, start):
    """Return (body, end) of the brace block starting at the first '{' >= start."""
    i = src.index("{", start)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1 : j], j + 1
    die("unbalanced braces")


def fn_src(src, name):
    m = re.search(r"\bpub (?:const )?fn " + name + r"\b", src)
    if not m:
        die(f"fn {name} not found")
    body, end = block_after(src, m.end())
    return src[m.start() : end], body


def split_top(s, sep):
    """Split on `sep` at paren/brace depth 0."""
    out, depth, cur = [], 0, ""
    i = 0
    while i < len(s):
        c = s[i]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        if depth == 0 and s.startswith(sep, i):
            out.append(cur)
            cur = ""
            i += len(sep)
            continue
        cur += c
        i += 1
    out.append(cur)
    return [x.strip() for x in out if x.strip()]


# ---------------------------------------------------------------- cost exprs
def cost_expr(e):
    """price::A | price::A.add(E) | E.scale(v) | Cost::ZERO"""
    e = e.strip()
    m = re.fullmatch(r"(.*)\.(add|scale)\((.*)\)", e, re.S)
    if m and balanced(m.group(1)) and balanced(m.group(3)):
        lhs, op, arg = m.groups()
        if op == "add":
            return f"({cost_expr(lhs)} + {cost_expr(arg)})"
        if not re.fullmatch(r"[a-z_][a-z0-9_]*", arg.strip()):
            die(f"scale arg not a variable: {arg}")
        return f"(scale {cost_expr(lhs)} {arg.strip()})"
    m = re.fullmatch(r"(?:price::)?([A-Z_0-9]+)", e)
    if m:
        return m.group(1)
    if e == "Cost::ZERO":
        return "(0 : Cost Res)"
    die(f"unsupported cost expression: {e!r}")


def balanced(s):
    d = 0
    for c in s:
        d += c in "({["
        d -= c in ")}]"
        if d < 0:
            return False
    return d == 0


# ---------------------------------------------------------------- Prog stmts
def call_stmt(st):
    st = st.strip().rstrip(";").strip()
    st = re.sub(r"^let \w+ = ", "", st)
    m = re.fullmatch(r"m\.(\w+)\((.*)\)\??", st, re.S)
    if not m or m.group(1) not in CALLS:
        return None
    c = CALLS[m.group(1)]
    if c == "copyBytes":
        a = m.group(2).strip()
        if not re.fullmatch(r"[a-z_]\w*", a):
            die(f"copy_bytes arg: {a}")
        return f"(.op (.copyBytes {a}))"
    return f"(.op .{c})"


def stmts_prog(body):
    """Translate a statement block of Mapper calls / counted loops to Prog."""
    body = body.strip()
    items = []
    i = 0
    toks = []
    # tokenise into statements, treating `while ... { }` as one
    while i < len(body):
        rest = body[i:].lstrip()
        i = len(body) - len(rest)
        if not rest:
            break
        m = re.match(r"while (\w+) < (\w+) \{", rest)
        if m:
            inner, end = block_after(body, i)
            toks.append(("while", m.group(1), m.group(2), inner))
            i = end
            continue
        j = rest.find(";")
        if j < 0:
            toks.append(("stmt", rest))
            break
        toks.append(("stmt", rest[: j + 1]))
        i += j + 1
    pending_counter = None
    for t in toks:
        if t[0] == "while":
            _, var, bound, inner = t
            if pending_counter != var:
                die(f"while {var} without `let mut {var} = 0;`")
            parts = [p for p in split_top(inner, ";")]
            if not parts or parts[-1] != f"{var} += 1":
                die(f"loop over {var} must end with `{var} += 1;`")
            items.append(f"(.rep {bound} {seq([must_call(p) for p in parts[:-1]])})")
            pending_counter = None
            continue
        st = t[1].strip()
        m = re.fullmatch(r"let mut (\w+) = 0;", st)
        if m:
            pending_counter = m.group(1)
            continue
        if st.rstrip(";") == "Ok(())":
            continue
        items.append(must_call(st))
    return seq(items)


def must_call(st):
    c = call_stmt(st)
    if c is None:
        die(f"unsupported statement: {st!r}")
    return c


def seq(items):
    if not items:
        return ".skip"
    acc = items[-1]
    for it in reversed(items[:-1]):
        acc = f"(.seq {it} {acc})"
    return acc


# ---------------------------------------------------------------- bool exprs
def bool_expr(e, selfname):
    e = " ".join(e.split())
    e = re.sub(r"\bself\.", selfname + ".", e)
    e = re.sub(r"(?<![&])&(?![&])", "&&&", e)
    if re.search(r"[^\w\s.<>=!&|()]", e):
        die(f"unsupported boolean expression: {e!r}")
    return e


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args()

    raw = open(SRC).read()
    src = strip_comments(raw)
    out = []
    w = out.append
    w("import FormLang.Core\n")
    w("/-! GENERATED by rust-kernel/scripts/sidedoor-lean-extract.py from")
    w("crates/kernel/src/sidedoor.rs. Do not edit; rerun the script with --write.")
    w("Checked for drift by rust-kernel/scripts/verify-lean-link.sh. -/\n")
    w("namespace FormLang.RustGen\n")
    # Cost struct fields must be exactly the six we map.
    cbody, _ = block_after(src, src.index("pub struct Cost"))
    fields = re.findall(r"pub (\w+): u64", cbody)
    if fields != FIELDS:
        die(f"Cost fields changed: {fields}")
    w("/-- `sidedoor::Cost` fields, in order: " + ", ".join(FIELDS) + ". -/")
    w("inductive Res | " + " | ".join(RES) + "\n  deriving DecidableEq, Repr\n")
    w("def rc (r w a f b z : Nat) : Cost Res :=")
    w("  ⟨fun | .ptRead => r | .ptWrite => w | .alloc => a | .flush => f | .copy => b | .zero => z⟩")
    w("/-- `Cost::scale`. -/")
    w("def scale (c : Cost Res) (n : Nat) : Cost Res := ⟨fun x => c.get x * n⟩\n")
    # price constants
    for name, args in re.findall(r"pub const ([A-Z_0-9]+): Cost = c\(([^)]*)\);", src):
        nums = [x.strip() for x in args.split(",")]
        if len(nums) != 6 or not all(n.isdigit() for n in nums):
            die(f"price {name}: {args}")
        w(f"def {name} : Cost Res := rc {' '.join(nums)}")
    w("")
    for name, val in re.findall(r"pub const (R_[A-Z_]+): u8 = (\d+);", src):
        w(f"def {name} : Nat := {val}")
    for name, val in re.findall(r"pub const (E[A-Z]+): i64 = (\d+);", src):
        w(f"def {name} : Nat := {val}")
    w("")
    # Mapper calls and CountingMapper charges
    w("/-- `sidedoor::Mapper` methods (addresses and frames abstracted away). -/")
    w("inductive MCall | map4k | unmap4k | protect4k | freshFrame | flush | copyBytes (n : Nat) | switchRoot\n")
    im = src.index("impl Mapper for CountingMapper")
    ibody, _ = block_after(src, im)
    w("/-- `impl Mapper for CountingMapper`: the price each call is charged. -/")
    w("def charge : MCall → Cost Res")
    seen = set()
    for fname, _args in re.findall(r"fn (\w+)\(([^)]*)\)", ibody):
        fsrc_start = ibody.index("fn " + fname + "(")
        fbody, _ = block_after(ibody, fsrc_start)
        ch = re.findall(r"self\.charge\((.*?)\)\s*;?\s*(?:\n|$)", fbody)
        if len(ch) != 1:
            die(f"CountingMapper::{fname}: expected one charge, got {ch}")
        lean = CALLS[fname]
        pat = f".{lean} n" if lean == "copyBytes" else f".{lean}"
        w(f"  | {pat} => {cost_expr(ch[0])}")
        seen.add(fname)
    if seen != set(CALLS):
        die(f"CountingMapper methods {seen} != {set(CALLS)}")
    w("")
    w("/-- The ghost meter as a form-lang interface (state: none; cost: `charge`). -/")
    w("abbrev HalM : Iface Res := ⟨MCall, Unit, fun c _ => ((), charge c)⟩\n")
    # LinuxOp
    ebody, _ = block_after(src, src.index("pub enum LinuxOp"))
    variants = re.findall(r"(\w+) \{ (\w+): u64 \}", ebody)
    w("inductive LinuxOp")
    for v, f in variants:
        w(f"  | {v} ({f} : Nat)")
    w("")
    _, pbody = fn_src(src, "linux_price")
    w("/-- `linux_price`. -/")
    w("def linuxPrice : LinuxOp → Cost Res")
    arms = arms_of(pbody)
    for v, f, rhs in arms:
        w(f"  | .{v} {f} => {cost_expr(rhs.rstrip(','))}")
    w("")
    _, rbody = fn_src(src, "linux_run")
    w("/-- `linux_run`: the Linux path as a program over the Mapper interface. -/")
    w("def linuxRun : LinuxOp → Prog MCall Unit")
    for v, f, rhs in arms_of(rbody):
        rhs = rhs.strip().rstrip(",").strip()
        if rhs.startswith("{"):
            rhs = rhs[1:-1]
        w(f"  | .{v} {f} => {stmts_prog(rhs)}")
    w("")
    # caps
    sbody, _ = block_after(src, src.index("pub struct SideCap"))
    capf = re.findall(r"(\w+): (\w+),", sbody)
    if capf != [("tenant", "TenantId"), ("rights", "u8"), ("mint_no", "u64")]:
        die(f"SideCap fields changed: {capf}")
    w("structure SideCap where\n  tenant : Nat\n  rights : Nat\n  mint_no : Nat\n  deriving DecidableEq, Repr\n")
    kbody, _ = block_after(src, src.index("pub struct Kernel"))
    kf = re.findall(r"(\w+): u64,", kbody)
    w("structure KernelSt where")
    for f in kf:
        w(f"  {f} : Nat")
    w("")
    _, rb = fn_src(src, "restrict")
    m = re.fullmatch(r"\s*SideCap \{\s*rights: self\.rights & keep,\s*\.\.self\s*\}\s*", rb)
    if not m:
        die(f"restrict shape changed: {rb!r}")
    w("/-- `SideCap::restrict`. -/")
    w("def restrict (self : SideCap) (keep : Nat) : SideCap := { self with rights := self.rights &&& keep }\n")
    _, cb = fn_src(src, "check")
    m = re.fullmatch(r"\s*if (.*?) \{\s*return Err\(-EPERM\);\s*\}\s*Ok\((?:\(\)|hal::nospec::barrier\(\))\)\s*", cb, re.S)
    if not m:
        die(f"check shape changed: {cb!r}")
    # The lfence token (`hal::nospec::Fenced`) is cost- and state-free.
    w("/-- `Kernel::check`: `true` iff it returns `Ok(())` (else `Err(-EPERM)`). -/")
    w("def check (k : KernelSt) (cap : SideCap) (owner right : Nat) : Bool :=")
    w(f"  !({bool_expr(m.group(1), 'k')})\n")
    _, mb = fn_src(src, "may_defer")
    w("/-- `Domain::may_defer` (over the thread census). -/")
    w("def mayDefer (unaware_threads : Nat) : Bool :=")
    w(f"  {bool_expr(mb.replace('self.unaware_threads', 'unaware_threads'), 'd')}\n")
    pins = {}
    for name in PINS:
        s, _ = fn_src(raw, name)
        pins[name] = hashlib.sha256(s.encode()).hexdigest()[:16]
    w("end FormLang.RustGen")
    text = "\n".join(out) + "\n"
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import sidedoor_ops_lean as ops
    try:
        body = ops.generate(src)
    except ops.Fail as e:
        die(f"ops: {e}")
    ops_text = ("import RkProofs.RustRuntime\n\n"
                "/-! GENERATED by rust-kernel/scripts/sidedoor-lean-extract.py (scripts/sidedoor_ops_lean.py)\n"
                "from crates/kernel/src/sidedoor.rs: every side-door operation, statement by statement,\n"
                "in the Rust semantics of `RustRuntime.lean`. Do not edit. -/\n\n"
                "set_option linter.unusedVariables false\n\n"
                "namespace FormLang.RustGen\n\n" + body + "\nend FormLang.RustGen\n")
    import hal_cost_lean as halc
    try:
        hbody = halc.generate(open(SD_HAL).read(), HAL_DIR, KERNEL_DIR)
        import uaccess_lean as ual
        hbody += "\n" + ual.generate(open(os.path.join(HAL_DIR, "uaccess.rs")).read(),
                                     open(os.path.join(HAL_DIR, "pt_core.rs")).read())
        import verus_facts_lean as vfl
        hbody += "\n" + vfl.generate(HAL_DIR, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        hbody += "\n" + vfl.generate_iso(HAL_DIR, KERNEL_DIR, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    except (halc.Fail, OSError, Exception) as e:
        die(f"hal cost: {e}")
    hal_text = ("import RkProofs.RustSidedoorGen\n\n"
                "/-! GENERATED by rust-kernel/scripts/sidedoor-lean-extract.py (scripts/hal_cost_lean.py)\n"
                "from crates/kernel/src/sidedoor_hal.rs (`impl Mapper for HalMapper`) and the\n"
                "`hal::cost` call sites reachable in crates/hal/src. Do not edit. -/\n\n"
                "namespace FormLang.RustGen\n\n" + hbody + "\nend FormLang.RustGen\n")

    want_pins = {}
    if os.path.exists(PIN_FILE):
        for line in open(PIN_FILE):
            if line.strip() and not line.startswith("#"):
                k, v = line.split()
                want_pins[k] = v
    if a.write:
        open(OUT, "w").write(text)
        open(OPS_OUT, "w").write(ops_text)
        open(HAL_OUT, "w").write(hal_text)
        with open(PIN_FILE, "w") as f:
            f.write("# Reviewed hand mirrors (FormLang/RustLink.lean). Bump only after review.\n")
            for k, v in pins.items():
                f.write(f"{k} {v}\n")
        print(f"wrote {OUT} and {PIN_FILE}")
        return
    bad = False
    # pt_core walker + Verus MMU spec mirror (scripts/pt_walk_lean.py; proofs and
    # mutants: scripts/verify-pt-walk-lean.sh).
    import pt_walk_lean as ptw
    try:
        if open(ptw.OUT).read() != ptw.generate(open(ptw.SRC).read()):
            raise ptw.Fail(f"{ptw.OUT} is not what pt_core.rs generates; rerun scripts/pt_walk_lean.py --write")
    except (ptw.Fail, OSError) as e:
        print(f"DRIFT: pt walk: {e}", file=sys.stderr)
    if not os.path.exists(HAL_OUT) or open(HAL_OUT).read() != hal_text:
        print(f"DRIFT: {HAL_OUT} is not what sidedoor_hal.rs + crates/hal generate; rerun --write", file=sys.stderr)
        bad = True
    if not os.path.exists(OPS_OUT) or open(OPS_OUT).read() != ops_text:
        print(f"DRIFT: {OPS_OUT} is not what sidedoor.rs generates; rerun --write and re-check Lean", file=sys.stderr)
        bad = True
    if not os.path.exists(OUT) or open(OUT).read() != text:
        print(f"DRIFT: {OUT} is not what sidedoor.rs generates; rerun --write and re-check Lean", file=sys.stderr)
        bad = True
    for k, v in pins.items():
        if want_pins.get(k) != v:
            print(f"DRIFT: hand-mirrored fn `{k}` changed ({want_pins.get(k)} -> {v}); "
                  "re-review FormLang/RustLink.lean then --write", file=sys.stderr)
            bad = True
    if bad:
        sys.exit(1)
    print("sidedoor-lean-extract: no drift")


def arms_of(body):
    m = re.search(r"match op \{", body)
    if not m:
        die("match op not found")
    inner, _ = block_after(body, m.start())
    arms = []
    for part in re.split(r"(?=LinuxOp::)", inner):
        part = part.strip()
        if not part:
            continue
        mm = re.match(r"LinuxOp::(\w+) \{ (\w+) \} =>(.*)", part, re.S)
        if not mm:
            die(f"match arm: {part!r}")
        arms.append(mm.groups())
    return arms


if __name__ == "__main__":
    main()
