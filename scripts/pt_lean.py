#!/usr/bin/env python3
"""Extract the real 4-level page-table walker of crates/hal/src/pt_core.rs to Lean.

Statement-level translation (fail-closed on any other shape) of

  is_canonical_address, p4_index..p1_index, leaf_live,
  walk_to_l1, leaf_entry_in, next_or_alloc, unmap_4k_entry_in, map_4k_soft_in

into proofs/lean/RkProofs/RustPtGen.lean, over an abstract `TableMemory`
(`Mem`: entry contents, ownership, and an allocation oracle honouring the
`alloc_table` contract). Rust `u64` bit operations become `Nat` ones (exact for
u64 inputs: `&`, `|`, `>>` never leave 64 bits). Verus ghost code
(`proof!`/`proof_decl!` under `#[cfg(verus_keep_ghost)]`) is stripped.
`soft_bits_admitted` and `checked_leaf_4k` (the leaf gate, Verus-proved
separately) are parameters of the generated `map4kSoftIn`, so theorems about it
hold for every gate.

RustPtWalk.lean proves the generated code refines RustAddrSpace.Step on other
tenants (lemma_cross_root). Usage:
  scripts/pt_lean.py --write | --check      (PT_SRC / PT_LEAN_OUT override paths)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.environ.get("PT_SRC", os.path.join(os.environ.get("HAL_SRC", os.path.join(ROOT, "crates/hal/src")), "pt_core.rs"))
OUT = os.environ.get("PT_LEAN_OUT", os.path.join(ROOT, "proofs/lean/RkProofs/RustPtGen.lean"))


class Fail(Exception):
    pass


def strip(src):
    src = re.sub(r"//[^\n]*", "", src)
    # Drop ghost statements: #[cfg(verus_keep_ghost)] proof!{..} / proof_decl!{..}
    out, i = [], 0
    pat = re.compile(r"#\[cfg\(verus_keep_ghost\)\]\s*(proof!|proof_decl!)\s*\{")
    while True:
        m = pat.search(src, i)
        if not m:
            out.append(src[i:])
            break
        out.append(src[i : m.start()])
        j, dep = m.end() - 1, 0
        while True:
            if src[j] == "{":
                dep += 1
            elif src[j] == "}":
                dep -= 1
                if dep == 0:
                    break
            j += 1
        i = j + 1
    return "".join(out)


def fn_body(src, name):
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b(?:<[^>]*>)?\s*\(([^)]*)\)[^{;]*\{", src)
    if not m:
        raise Fail(f"fn {name} not found")
    i, dep = m.end() - 1, 0
    for j in range(i, len(src)):
        if src[j] == "{":
            dep += 1
        elif src[j] == "}":
            dep -= 1
            if dep == 0:
                return " ".join(src[i + 1 : j].split())
    raise Fail(f"unbalanced {name}")


def const(src, name):
    m = re.search(r"pub const " + name + r": u64 = ([^;]+);", src)
    if not m:
        raise Fail(f"const {name}")
    return expr(m.group(1))


# ---------------------------------------------------------------- expressions
TOK = re.compile(r'\s*("[^"]*"|0x[0-9A-Fa-f_]+|\d+|[A-Za-z_][A-Za-z_0-9]*(?:\.0)?|<<|>>|==|!=|<=|>=|&&|\|\||[&|!<>(),{}])')
FNS = {
    "is_canonical_address": "isCanonical", "p4_index": "p4Index", "p3_index": "p3Index",
    "p2_index": "p2Index", "p1_index": "p1Index", "leaf_live": "leafLive",
    "walk_to_l1": "walkToL1", "soft_bits_admitted": "admit", "checked_leaf_4k": "checkedLeaf",
}
CONSTS = {"FLAG_PRESENT", "FLAG_WRITABLE", "FLAG_USER", "FLAG_HUGE", "FLAG_NO_EXECUTE", "FLAG_SHARED",
          "FLAG_PROT_NONE", "FLAG_COW", "FLAG_COW_W", "COW_GEN_MASK", "COW_SOFT", "ADDR"}
OPS = {"&": "&&&", "|": "|||", "<<": "<<<", ">>": ">>>", "==": "==", "!=": "!=", "<=": "≤", ">=": "≥",
       "<": "<", ">": ">", "&&": "&&", "||": "||", "!": "!", "(": "(", ")": ")"}
VARS = {"vaddr", "addr", "root", "e", "t1", "t2", "table", "index", "user_bit", "entry", "fresh", "soft",
        "flags", "frame", "e1", "leaf", "old", "l", "t", "p1", "p2", "p3"}


def toks(s):
    out, i = [], 0
    s = s.strip()
    while i < len(s):
        m = TOK.match(s, i)
        if not m:
            raise Fail(f"unsupported expression {s!r} at {s[i:]!r}")
        out.append(m.group(1))
        i = m.end()
    return out


def expr(s):
    """Translate a side-effect-free Rust u64/bool expression. Rust and Lean
    agree on the relative precedence of & > | > comparisons > && > ||."""
    # `(..) as usize` of a 9-bit index is lossless.
    s = re.sub(r"^\((.*)\) as usize$", r"(\1)", s.strip())
    t = toks(s)
    out, i = [], 0
    while i < len(t):
        x = t[i]
        if x in FNS and i + 1 < len(t) and t[i + 1] == "(":
            j, dep, args, cur = i + 1, 0, [], []
            while True:
                y = t[j]
                if y == "(":
                    dep += 1
                    if dep == 1:
                        j += 1
                        continue
                elif y == ")":
                    dep -= 1
                    if dep == 0:
                        break
                if y == "," and dep == 1:
                    args.append(cur)
                    cur = []
                else:
                    cur.append(y)
                j += 1
            if cur:
                args.append(cur)
            out.append("(" + FNS[x] + "".join(" (" + expr(" ".join(a)) + ")" for a in args) + ")")
            i = j + 1
            continue
        if x == "m":  # the TableMemory handle passed to walk_to_l1
            out.append("m")
        elif x == "flags.0":
            out.append("flags")
        elif x in VARS or x in CONSTS:
            out.append(x)
        elif x[0].isdigit():
            out.append(str(int(x.replace("_", ""), 0)))
        elif x in OPS:
            out.append(OPS[x])
        else:
            raise Fail(f"unsupported token {x!r} in {s!r}")
        i += 1
    return " ".join(out).replace("( ", "(").replace(" )", ")")


# ---------------------------------------------------------------- statements
def split_stmts(body):
    """Top-level statements: `...;` or `if ... { } [else { }]` or a final expr."""
    out, cur, dep, i = [], "", 0, 0
    while i < len(body):
        c = body[i]
        cur += c
        if c in "({":
            dep += 1
        elif c in ")}":
            dep -= 1
            if dep == 0 and c == "}" and cur.strip().startswith("if "):
                rest = body[i + 1 :].lstrip()
                if rest.startswith("else"):
                    i += 1
                    continue
                out.append(cur.strip())
                cur = ""
        elif c == ";" and dep == 0:
            out.append(cur.strip())
            cur = ""
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def block(s):
    s = s.strip()
    if not (s.startswith("{") and s.endswith("}")):
        raise Fail(f"block {s!r}")
    return s[1:-1].strip()


def parse_if(st):
    m = re.match(r"if (.*?) \{", st)
    i, dep = m.end() - 1, 0
    for j in range(i, len(st)):
        if st[j] == "{":
            dep += 1
        elif st[j] == "}":
            dep -= 1
            if dep == 0:
                break
    then_b, rest = st[i : j + 1], st[j + 1 :].strip()
    else_b = None
    if rest:
        if not rest.startswith("else"):
            raise Fail(f"if tail {rest!r}")
        else_b = rest[4:].strip()
    return m.group(1), block(then_b), (block(else_b) if else_b is not None else None)


def value(v):
    """Rust return/tail value -> Lean."""
    v = v.strip()
    if v == "None":
        return "none"
    for ctor, lean in (("Some", "some"), ("Ok", ".ok"), ("Err", ".error")):
        if v.startswith(ctor + "(") and v.endswith(")"):
            inner = v[len(ctor) + 1 : -1].strip()
            if inner.startswith('"'):
                return f"({lean} {inner})"
            return f"({lean} {value(inner)})"
    m = re.fullmatch(r"if (.*?) \{ (.*?) \} else \{ (.*?) \}", v)
    if m:
        return f"(if {expr(m.group(1))} then {value(m.group(2))} else {value(m.group(3))})"
    return "(" + expr(v) + ")"


class Fn:
    def __init__(self, mut):
        self.mut = mut  # mutating fns return (result, m)

    def ret(self, v):
        return f"({value(v)}, m)" if self.mut else value(v)

    def stmts(self, ss, ind):
        p = "  " * ind
        if not ss:
            raise Fail("block falls through without a value")
        st, rest = ss[0], ss[1:]
        if st.startswith("return "):
            if rest:
                raise Fail(f"dead code after {st!r}")
            return p + self.ret(st[7:].rstrip(";"))
        if st.startswith("if ") and not st.endswith(";"):
            c, tb, eb = parse_if(st)
            tss = split_stmts(tb)
            ess = split_stmts(eb) if eb else []
            if not rest and eb is not None and len(tss) == 1 and len(ess) == 1 and not tss[0].endswith(";") \
                    and not tss[0].startswith("return"):
                return p + self.ret(st)  # tail if-expression
            return (f"{p}if {expr(c)} then\n{self.stmts(tss + ([] if tss and tss[-1].startswith('return') else rest), ind + 1)}\n"
                    f"{p}else\n{self.stmts(ess + rest, ind + 1)}")
        if not st.endswith(";"):
            if rest:
                raise Fail(f"non-tail expression {st!r}")
            return p + self.ret(st)
        st = st[:-1].strip()
        m = re.fullmatch(r"m\.write\((.*)\)", st)
        if m and self.mut:
            a = [x.strip() for x in m.group(1).rstrip(", ").split(",")]
            if len(a) != 3:
                raise Fail(f"write {st!r}")
            return f"{p}let m := wr m ({expr(a[0])}) ({expr(a[1])}) ({expr(a[2])})\n" + self.stmts(rest, ind)
        m = re.fullmatch(r"let (\w+) = (.*)", st)
        if not m:
            raise Fail(f"unsupported statement {st!r}")
        x, rhs = m.groups()
        mm = re.fullmatch(r"match (.*?) \{ (Some|Ok)\((\w+)\) => (.*?), (None|Err\((\w+)\)) => return (.*?),? \}", rhs)
        if mm:
            scrut, okc, b, okv, errc, errb, errv = mm.groups()
            sc = self.call(scrut)
            okp = "some" if okc == "Some" else ".ok"
            errp = "none" if errc == "None" else f".error {errb}"
            okval = expr(okv)
            if self.mut and sc[1]:
                return (f"{p}match {sc[0]} with\n{p}| ({errp}, m) => {self.ret(errv)}\n"
                        f"{p}| ({okp} {b}, m) =>\n{p}  let {x} := {okval}\n" + self.stmts(rest, ind + 1))
            return (f"{p}match {sc[0]} with\n{p}| {errp} => {self.ret(errv)}\n"
                    f"{p}| {okp} {b} =>\n{p}  let {x} := {okval}\n" + self.stmts(rest, ind + 1))
        mr = re.fullmatch(r"m\.read\((.*?), (.*)\)", rhs)
        if mr:
            return f"{p}let {x} := m.ent ({expr(mr.group(1))}) ({expr(mr.group(2))})\n" + self.stmts(rest, ind)
        mn = re.fullmatch(r"next_or_alloc\(m, (.*?), (.*?), (\w+)\)", rhs)
        if mn and self.mut:
            # bind the result; the following `match rN` destructures it
            return (f"{p}let ({x}, m) := nextOrAlloc m ({expr(mn.group(1))}) ({expr(mn.group(2))}) ({expr(mn.group(3))})\n"
                    + self.stmts(rest, ind))
        return f"{p}let {x} := {expr(rhs)}\n" + self.stmts(rest, ind)

    def call(self, s):
        """Scrutinee of a `let x = match S { .. }`: (lean, threads_memory)."""
        if s == "m.alloc_table()" and self.mut:
            return "allocTable m", True
        m = re.fullmatch(r"walk_to_l1\(m, (\w+), (\w+)\)", s)
        if m:
            return f"walkToL1 m {m.group(1)} {m.group(2)}", False
        m = re.fullmatch(r"checked_leaf_4k\((\w+), (\w+), flags\)", s)
        if m:
            return f"checkedLeaf {m.group(1)} {m.group(2)} flags", False
        if re.fullmatch(r"r[0-9]", s) and self.mut:
            return s, False
        raise Fail(f"unsupported match scrutinee {s!r}")


def gen(src):
    s = strip(src)
    w = []
    w.append("""/-! GENERATED by rust-kernel/scripts/pt_lean.py from crates/hal/src/pt_core.rs.
Do not edit; rerun the script with --write. Drift-checked (`--check`) and
mutation-tested by scripts/verify-lean-link.sh; RustPtWalk.lean proves it. -/

namespace RkProofs.RustPtGen

/-- `TableMemory`: `ent t i` = `entry(t, i)`, `own t` = `allocated(t)`; `pick`
is the allocator oracle (`alloc_table` returns `pick own`). -/
structure Mem where
  ent : Nat → Nat → Nat
  own : Nat → Bool
  pick : (Nat → Bool) → Option Nat

/-- `TableMemory::write`. -/
def wr (m : Mem) (t i v : Nat) : Mem :=
  { m with ent := fun t' i' => if t' = t ∧ i' = i then v else m.ent t' i' }

/-- `TableMemory::alloc_table`: a fresh, owned, zero-filled table. -/
def allocTable (m : Mem) : Option Nat × Mem :=
  match m.pick m.own with
  | none => (none, m)
  | some t => (some t, { m with own := fun t' => t' == t || m.own t',
                                ent := fun t' i => if t' = t then 0 else m.ent t' i })
""")
    for c in ["FLAG_PRESENT", "FLAG_WRITABLE", "FLAG_USER", "FLAG_HUGE", "FLAG_NO_EXECUTE", "FLAG_SHARED",
              "FLAG_PROT_NONE", "FLAG_COW", "FLAG_COW_W", "COW_GEN_MASK", "COW_SOFT", "ADDR"]:
        w.append(f"def {c} : Nat := {const(s, c)}")
    w.append("")
    b = fn_body(s, "is_canonical_address")
    w.append(f"def isCanonical (addr : Nat) : Bool :=\n  {expr(b)}\n")
    for k in (4, 3, 2, 1):
        b = fn_body(s, f"p{k}_index")
        w.append(f"def p{k}Index (vaddr : Nat) : Nat :=\n  {expr(b)}\n")
    b = fn_body(s, "leaf_live")
    w.append(f"def leafLive (e : Nat) : Bool :=\n  {expr(b)}\n")
    specs = [
        ("walk_to_l1", "walkToL1 (m : Mem) (root vaddr : Nat) : Option Nat", False),
        ("leaf_entry_in", "leafEntryIn (m : Mem) (root vaddr : Nat) : Option Nat", False),
        ("next_or_alloc", "nextOrAlloc (m : Mem) (table index user_bit : Nat) : Except String Nat × Mem", True),
        ("unmap_4k_entry_in", "unmap4kEntryIn (m : Mem) (root vaddr : Nat) : Option Nat × Mem", True),
        ("map_4k_soft_in", "map4kSoftIn (admit : Nat → Nat → Bool) (checkedLeaf : Nat → Nat → Nat → Except String Nat)\n"
         "    (m : Mem) (root vaddr frame flags soft : Nat) : Except String Nat × Mem", True),
    ]
    for rust, sig, mut in specs:
        body = fn_body(s, rust)
        w.append(f"/-- `pt_core::{rust}`. -/")
        w.append(f"def {sig} :=")
        w.append(Fn(mut).stmts(split_stmts(body), 1))
        w.append("")
    w.append("end RkProofs.RustPtGen")
    return "\n".join(w) + "\n"


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "--check"
    try:
        text = gen(open(SRC).read())
    except Fail as e:
        print(f"pt_lean: extraction failed (fail-closed): {e}", file=sys.stderr)
        sys.exit(2)
    if mode == "--write":
        open(OUT, "w").write(text)
        print(f"wrote {OUT}")
    elif mode == "--print":
        sys.stdout.write(text)
    else:
        if not os.path.exists(OUT) or open(OUT).read() != text:
            print(f"DRIFT: {OUT} is not what {SRC} generates; rerun scripts/pt_lean.py --write", file=sys.stderr)
            sys.exit(1)
        print("pt_lean: RustPtGen.lean matches pt_core.rs")


if __name__ == "__main__":
    main()
