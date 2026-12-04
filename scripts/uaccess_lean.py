#!/usr/bin/env python3
"""Extract the uaccess user-range gate (crates/hal/src/uaccess.rs) to Lean.

Emits `USER_MIN`, `USER_MAX` and `isValidUserRange` (statement-level
translation of `is_valid_user_range`, fail-closed on any other shape), and
structurally checks that every usercopy runs the raw copy only after the
range gate (`copy_from_user`/`copy_to_user` -> `copy_checked` ->
`validate_copy_span` -> `UserPages::new` -> `is_valid_user_range`). The pt_core
mirror (Verus-verified) must translate to the identical Lean term.
"""
import re


class Fail(Exception):
    pass


def _strip(s):
    return re.sub(r"//[^\n]*", "", s)


def _fn(src, name):
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b[^{;]*\{", src)
    if not m:
        raise Fail(f"fn {name} not found")
    i = m.end() - 1
    dep = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            dep += 1
        elif src[j] == "}":
            dep -= 1
            if dep == 0:
                return " ".join(src[i + 1 : j].split())
    raise Fail(f"unbalanced {name}")


def _const(src, name):
    m = re.search(r"pub const " + name + r": u64 = (0x[0-9A-Fa-f_]+|\d+);", src)
    if not m:
        raise Fail(f"const {name}")
    return int(m.group(1).replace("_", ""), 0)


TOK = re.compile(r"\s*(USER_MIN|USER_MAX|user_ptr|end|len|0x[0-9A-Fa-f_]+|\d+|<=|>=|==|!=|&&|\|\||<|>|\+|-|\(|\))")
MAP = {"user_ptr": "p", "end": "(p + len)", "len": "len", "&&": "∧", "||": "∨", "<=": "≤", ">=": "≥", "!=": "≠", "==": "="}


def _expr(e):
    m = re.fullmatch(r"\((\w+)\.\.(\w+)\)\.contains\(&(\w+)\)", e)
    if m:
        a, b, x = (MAP.get(g, g) for g in m.groups())
        return f"decide ({a} ≤ {x} ∧ {x} < {b})"
    out, i = [], 0
    while i < len(e):
        t = TOK.match(e, i)
        if not t:
            raise Fail(f"uaccess: unsupported expr {e!r}")
        g = t.group(1)
        out.append(str(int(g.replace("_", ""), 0)) if g[0].isdigit() else MAP.get(g, g))
        i = t.end()
    return "decide (" + " ".join(out) + ")"


def is_valid(src):
    b = _fn(src, "is_valid_user_range")
    m = re.fullmatch(
        r"if len == 0 \{ return (.+?); \} if user_ptr (<|<=) USER_MIN \{ return false; \} "
        r"match user_ptr\.checked_add\(len as u64\) \{ Some\(end\) => (.+?), None => false, \}", b)
    if not m:
        raise Fail(f"is_valid_user_range shape changed: {b!r}")
    e0, op, e1 = m.groups()
    lo = _expr(f"user_ptr {op} USER_MIN")
    return (f"  if len = 0 then {_expr(e0)}\n"
            f"  else if {lo} then false\n"
            f"  else if p + len < 2 ^ 64 then {_expr(e1)} else false")


def check_copy_gate(src):
    up = _fn(src, "new")
    if not re.search(r"if len == 0 \|\| !is_valid_user_range\(addr, len\) \{ return None; \}", up):
        raise Fail("UserPages::new no longer gates on is_valid_user_range")
    vs = _fn(src, "validate_copy_span")
    if not vs.startswith("let pages = UserPages::new(addr, len).ok_or(-EFAULT)?;"):
        raise Fail("validate_copy_span no longer starts with the UserPages gate")
    cc = _fn(src, "copy_checked")
    if not re.fullmatch(r"if len == 0 \{ return Ok\(\(\)\); \} validate_copy_span\(addr, len, page_accessible\)\?; "
                        r"let status = copy\(\); .*", cc):
        raise Fail("copy_checked no longer validates before copy()")
    for f in ("copy_from_user", "copy_to_user"):
        b = _fn(src, f)
        for m in re.finditer(r"instruction_copy::", b):
            pre = b[: m.start()]
            k = pre.rfind("copy_checked(user_ptr, ")
            if k < 0 or pre[k:].count("(") - pre[k:].count(")") < 1:
                raise Fail(f"{f}: raw copy outside copy_checked")
        if "instruction_copy::" not in b:
            raise Fail(f"{f}: copy path not found")


def generate(uaccess_src, pt_core_src):
    u, p = _strip(uaccess_src), _strip(pt_core_src)
    lo, hi = _const(u, "USER_MIN"), _const(u, "USER_MAX")
    if (lo, hi) != (_const(p, "USER_MIN"), _const(p, "USER_MAX")):
        raise Fail("uaccess and pt_core disagree on USER_MIN/USER_MAX")
    body = is_valid(u)
    pbody = is_valid(p)
    check_copy_gate(u)
    return "\n".join([
        f"def USER_MIN : Nat := {lo}",
        f"def USER_MAX : Nat := {hi}",
        "",
        "/-- `hal::uaccess::is_valid_user_range` (extracted; `u64` add overflow is the `2^64` test). -/",
        "def isValidUserRange (p len : Nat) : Bool :=",
        body,
        "",
        "/-- `hal::pt_core::is_valid_user_range` (Verus-verified mirror, extracted). -/",
        "def isValidUserRangeCore (p len : Nat) : Bool :=",
        pbody,
        "",
        "/-- Extractor-checked: every usercopy runs the raw copy only inside `copy_checked`,",
        "after `validate_copy_span` -> `UserPages::new` -> `is_valid_user_range`. -/",
        "def copyGated : Bool := true",
    ]) + "\n"
