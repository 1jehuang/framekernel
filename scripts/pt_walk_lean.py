#!/usr/bin/env python3
"""Extract the pt_core 4-level page-table walker to Lean.

Translates, statement by statement, both the *executable* walker in
crates/hal/src/pt_core.rs (`is_canonical_address`, `p{4,3,2,1}_index`,
`leaf_live`, `walk_to_l1`, `leaf_entry_in`) and the *Verus spec* it is
verified against (`leaf_va`, `sidx`, `next_table`, `tbl`, `live`, `view`)
into proofs/lean/RkProofs/RustPtWalkGen.lean. RustPtWalk.lean then proves
in Lean, for every table memory, that the extracted walker equals the
extracted MMU spec. Both sides come from the same Rust file, independently,
so a semantic mutation of the walker either breaks the Lean proof or is
rejected by this (deliberately strict) translator.

Accepted subset: u64 constants `1 << n` / hex / `A | B`; fn bodies made of
`if C { return R; }`, `let x = E;`, `let x = match E { Some(t) => t, None
=> return None, };`, `if C { A } else { B }`, `match E { Some(t) => A,
None => B, }` and a tail expression; expressions over identifiers,
literals, `& | >> == != <= >= < > || && !`, calls and `m.read/m.entry`.
Anything else exits non-zero.

Usage: pt_walk_lean.py --write | --check   (env PT_CORE_SRC, PT_WALK_LEAN_OUT)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HAL_DIR = os.environ.get("HAL_SRC", os.path.join(ROOT, "crates/hal/src"))
SRC = os.environ.get("PT_CORE_SRC", os.path.join(HAL_DIR, "pt_core.rs"))
OUT = os.environ.get("PT_WALK_LEAN_OUT", os.path.join(ROOT, "proofs/lean/RkProofs/RustPtWalkGen.lean"))

CONSTS = ["FLAG_PRESENT", "FLAG_HUGE", "FLAG_PROT_NONE", "ADDR"]
EXEC = ["is_canonical_address", "p4_index", "p3_index", "p2_index", "p1_index",
        "leaf_live", "walk_to_l1", "leaf_entry_in"]
SPEC = ["leaf_va", "sidx", "next_table", "tbl", "live", "view"]
TYPES = {"u64": "UInt64", "usize": "UInt64", "bool": "Bool", "int": "Nat",
         "&M": "Mem", "M": "Mem", "Option<u64>": "Option UInt64"}


class Fail(Exception):
    pass


def strip(src):
    src = re.sub(r"//[^\n]*", "", src)
    return src


def block(src, i):
    """Index of the brace matching src[i] == '{'."""
    dep = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            dep += 1
        elif src[j] == "}":
            dep -= 1
            if dep == 0:
                return j
    raise Fail("unbalanced braces")


def drop_ghost(b):
    # `#[cfg(verus_keep_ghost)] proof! { ... }` blocks are erased in the exec build.
    while True:
        m = re.search(r"#\[cfg\(verus_keep_ghost\)\]\s*proof!\s*\{", b)
        if not m:
            return b
        j = block(b, m.end() - 1)
        b = b[: m.start()] + b[j + 1:]


def find_fn(src, name, spec):
    kind = r"open spec fn" if spec else r"(?:const )?fn"
    m = re.search(r"(?:^|\n)(?:pub(?:\(crate\))? )?" + kind + r" " + name + r"\b(?:<[^>]*>)?\(([^)]*)\)\s*->\s*([^{]+?)\s*(?:decreases[^{]*)?\{", src)
    if not m:
        raise Fail(f"fn {name} not found (or signature shape changed)")
    j = block(src, m.end() - 1)
    params = []
    for p in m.group(1).split(","):
        p = p.strip()
        if not p:
            continue
        n, t = (x.strip() for x in p.split(":", 1))
        if t not in TYPES:
            raise Fail(f"{name}: param type {t}")
        params.append((n, TYPES[t]))
    ret = m.group(2).strip()
    if ret not in TYPES:
        raise Fail(f"{name}: return type {ret}")
    body = " ".join(drop_ghost(src[m.end(): j]).split())
    return params, TYPES[ret], body


TOK = re.compile(r"\s*(0x[0-9A-Fa-f_]+(?:u64)?|\d+(?:u64)?|[A-Za-z_]\w*|>>|<=|>=|==|!=|&&|\|\||[&|<>!(),.+-])")
BIN = {"&": "&&&", "|": "|||", ">>": ">>>", "==": "==", "!=": "!=", "<=": "≤", ">=": "≥",
       "<": "<", ">": ">", "&&": "&&", "||": "||", "-": "-"}


def expr(e, names):
    e = e.strip()
    toks, i = [], 0
    while i < len(e):
        t = TOK.match(e, i)
        if not t:
            raise Fail(f"unsupported expr {e!r}")
        toks.append(t.group(1))
        i = t.end()
    out, k = [], 0

    def atom():
        nonlocal k
        t = toks[k]
        if t == "(":
            k += 1
            s = seq(")")
            k += 1
            r = f"({s})"
        elif t == "!":
            k += 1
            r = f"!{atom()}"
        elif re.fullmatch(r"0x[0-9A-Fa-f_]+(u64)?|\d+(u64)?", t):
            k += 1
            v = int(t.replace("_", "").removesuffix("u64"), 0)
            r = f"({v} : UInt64)"
        elif t in ("Some", "None"):
            k += 1
            if t == "None":
                r = "none"
            else:
                k += 1
                r = f"(some ({seq(')')}))"
                k += 1
        elif re.fullmatch(r"[A-Za-z_]\w*", t):
            k += 1
            if k < len(toks) and toks[k] == "." and toks[k + 1] in ("read", "entry"):
                if t != "m":
                    raise Fail(f"memory access on {t}")
                k += 3
                args = args_until()
                r = f"(m {' '.join(args)})"
            elif k < len(toks) and toks[k] == "(":
                k += 1
                args = args_until()
                r = f"({t} {' '.join(args)})"
            else:
                if t not in names:
                    raise Fail(f"unknown name {t}")
                r = t
        else:
            raise Fail(f"unexpected token {t!r} in {e!r}")
        # postfix casts
        while k + 1 < len(toks) and toks[k] == "as" and toks[k + 1] in ("usize", "u64"):
            k += 2
        return r

    def args_until():
        nonlocal k
        args = []
        while toks[k] != ")":
            a = seq(",)")
            args.append(f"({a})")
            if toks[k] == ",":
                k += 1
        k += 1
        return args

    def seq(stop):
        nonlocal k
        parts = [atom()]
        while k < len(toks) and toks[k] not in stop:
            op = toks[k]
            if op not in BIN:
                raise Fail(f"unsupported operator {op!r} in {e!r}")
            k += 1
            parts += [BIN[op], atom()]
        return " ".join(parts)

    s = seq("")
    if k != len(toks):
        raise Fail(f"trailing tokens in {e!r}")
    return s


def stmts(b, names, ind):
    """Translate a statement-sequence body to a Lean term."""
    b = b.strip()
    pad = "  " * ind
    m = re.match(r"if (.+?) \{ return (.+?); \} (.+)$", b)
    if m and "{" not in m.group(1):
        c, r, rest = m.groups()
        return (f"{pad}if {expr(c, names)} then {expr(r, names)} else\n" + stmts(rest, names, ind))
    m = re.match(r"let (\w+) = match (.+?) \{ Some\((\w+)\) => (\w+), None => return None, \}; (.+)$", b)
    if m:
        x, e, t, t2, rest = m.groups()
        if t != t2:
            raise Fail("let-match binds a different name")
        return (f"{pad}match {expr(e, names)} with\n{pad}| none => none\n{pad}| some {x} =>\n"
                + stmts(rest, names | {x}, ind + 1))
    m = re.match(r"let (\w+) = ([^;{]+); (.+)$", b)
    if m:
        x, e, rest = m.groups()
        return f"{pad}let {x} := {expr(e, names)}\n" + stmts(rest, names | {x}, ind)
    m = re.match(r"if ([^{]+?) \{ (.+) \} else \{ (.+) \}$", b)
    if m:
        c, a, z = m.groups()
        # split `a } else if ... ` chains: only accept balanced then-branch
        thn = b[b.index("{"):]
        j = block(thn, 0)
        a = thn[1:j]
        rest = thn[j + 1:].strip()
        if rest.startswith("else if "):
            els = stmts(rest[5:], names, ind + 1)
        elif rest.startswith("else {") and rest.endswith("}"):
            els = stmts(rest[6:-1], names, ind + 1)
        else:
            raise Fail(f"if/else shape {b!r}")
        return (f"{pad}if {expr(c, names)} then\n" + stmts(a, names, ind + 1)
                + f"\n{pad}else\n" + els)
    m = re.fullmatch(r"match (.+?) \{ Some\((\w+)\) => (.+), None => (.+?),? \}", b)
    if m:
        e, t, a, z = m.groups()
        return (f"{pad}match {expr(e, names)} with\n{pad}| some {t} =>\n" + stmts(a, names | {t}, ind + 1)
                + f"\n{pad}| none =>\n" + stmts(z, names, ind + 1))
    if ";" in b or "{" in b or "return" in b:
        raise Fail(f"unsupported statement shape {b!r}")
    return pad + expr(b, names)


def const(src, name):
    m = re.search(r"pub const " + name + r": u64 = ([^;]+);", src)
    if not m:
        raise Fail(f"const {name}")
    v = m.group(1).strip()
    m2 = re.fullmatch(r"1 << (\d+)", v)
    if m2:
        return 1 << int(m2.group(1))
    if re.fullmatch(r"0x[0-9A-Fa-f_]+", v):
        return int(v.replace("_", ""), 16)
    raise Fail(f"const {name} shape {v!r}")


def fn_def(src, name, spec):
    params, ret, body = find_fn(src, name, spec)
    names = set(CONSTS) | {p for p, _ in params}
    rec = re.search(r"\b" + name + r"\(", body) is not None
    sig = " ".join(f"({p} : {t})" for p, t in params)
    term = stmts(body, names, 1)
    if rec:
        # Only the Verus `decreases k` shape: `if k <= 0 { base } else { .. f(.., k - 1) .. }`.
        if not body.startswith("if k <= 0 {") or ("k", "Nat") not in params:
            raise Fail(f"{name}: recursion shape")
        term = term.replace("if k ≤ (0 : UInt64) then", "if h : k = 0 then", 1)
        term = term.replace("k - (1 : UInt64)", "k - 1")
        if "if h : k = 0" not in term:
            raise Fail(f"{name}: recursion guard")
        tail = "\ntermination_by k\ndecreasing_by omega"
    else:
        tail = ""
    doc = ("Verus spec" if spec else "exec") + f" `pt_core::{name}` (extracted)"
    return f"/-- {doc}. -/\ndef {name} {sig} : {ret} :=\n{term}{tail}\n"


def generate(raw):
    src = strip(raw)
    out = ["/-! GENERATED by rust-kernel/scripts/pt_walk_lean.py from crates/hal/src/pt_core.rs.",
           "Do not edit; rerun with --write. Proofs: RkProofs/RustPtWalk.lean. -/",
           "",
           "set_option linter.unusedVariables false",
           "",
           "namespace RkProofs.PtWalk",
           "",
           "/-- `TableMemory::read`/`entry`: table frame, index -> 64-bit entry. -/",
           "abbrev Mem := UInt64 → UInt64 → UInt64",
           ""]
    for c in CONSTS:
        out.append(f"def {c} : UInt64 := {const(src, c)}")
    out.append("")
    for f in EXEC:
        out.append(fn_def(src, f, False))
    out.append("namespace Spec\n")
    for f in SPEC:
        d = fn_def(src, f, True)
        # sidx takes `k: int`; at its call sites k is a literal level or `k - 1`.
        d = d.replace("k == (1 : UInt64)", "k == 1").replace("k == (2 : UInt64)", "k == 2")
        d = d.replace("if k ≤ (0 : UInt64)", "if k ≤ 0")
        out.append(d)
    out.append("end Spec\n\nend RkProofs.PtWalk\n")
    text = "\n".join(out)
    # In the spec section, the level argument of sidx/tbl calls is a Nat literal.
    text = re.sub(r"\((sidx|tbl) (.*?)\(\((\d)\s*: UInt64\)\)\)", lambda m: f"({m.group(1)} {m.group(2)}({m.group(3)}))", text)
    return text


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("--write", "--check"):
        sys.exit(__doc__)
    try:
        text = generate(open(SRC).read())
    except Fail as e:
        print(f"pt_walk_lean: {e}", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "--write":
        open(OUT, "w").write(text)
        print(f"wrote {OUT}")
        return
    if not os.path.exists(OUT) or open(OUT).read() != text:
        print(f"DRIFT: {OUT} is not what pt_core.rs generates; rerun scripts/pt_walk_lean.py --write", file=sys.stderr)
        sys.exit(1)
    print("pt_walk_lean: no drift")


if __name__ == "__main__":
    main()
