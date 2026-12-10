#!/usr/bin/env python3
"""Extract the Rust bodies behind the composed tenant-isolation machine
(`proofs/lean/RkProofs/RustIsolation.lean`) into Lean
(`proofs/lean/RkProofs/RustIsolationGen.lean`).

The machine's guards and per-tenant state updates are no longer reviewed
mirrors: each definition below is translated from the production Rust body,
so a semantic change to the Rust changes the Lean definition and breaks the
Lean proofs that use it (mutants: scripts/verify-isolation-lean.sh).

Extracted (file::fn -> Lean):
  quota_step.rs::charge_step          -> chargeStep      (mmap / shmCreate quota)
  quota_step.rs::uncharge_step        -> unchargeStep    (munmap refund)
  mount_path.rs::under_spec           -> underSpec       (fs guard; is_under_bytes ensures == it)
  tenant_roots.rs::TenantRoots::admit -> admitRoot       (C2: mount-time root admission)
  pid_space.rs::PidSpace::alloc       -> pidAlloc        (C3: per-tenant visible pids)
  pid_space.rs::{PID_BASE, PID_LAST}  -> pidBase, pidLast
  cpu_acct.rs::charge_step            -> cpuCharge       (cgroup cpu.stat billing)
  cpu_acct.rs::stat_step              -> statStep        (cgroup cpu.stat read)

Semantics: integers are `Nat`; `u64::MAX` is 2^64-1; `-` is only used under
guards that make it exact (the Verus specs prove the Rust never wraps there).
The translator accepts a small fixed subset (let, if/else, early return,
||/&&/!, comparisons, + -, calls from a fixed table, `.len()`, indexing,
Some/None/Ok/Err, tuples, one `while i < self.X.len()` scan in `admit`) and
fails closed (exit 2) on anything else.

  --check   exit 1 if the checked-in Lean differs from what the Rust generates
  --write   regenerate (env ISOLATION_LEAN_OUT overrides the output path)
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KSRC = os.environ.get("KERNEL_SRC_DIR", os.path.join(ROOT, "crates/kernel/src"))
OUT = os.environ.get("ISOLATION_LEAN_OUT", os.path.join(ROOT, "proofs/lean/RkProofs/RustIsolationGen.lean"))


class Fail(Exception):
    pass


def strip_comments(s):
    return re.sub(r"//[^\n]*", "", s)


def block_end(s, b):
    d = 0
    for j in range(b, len(s)):
        d += s[j] == "{"
        d -= s[j] == "}"
        if d == 0:
            return j
    raise Fail("unbalanced braces")


def strip_tests(s):
    """Drop `#[cfg(test)] mod .. { .. }` (host tests are not kernel code)."""
    while True:
        m = re.search(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{", s)
        if not m:
            return s
        j = block_end(s, m.end() - 1)
        s = s[:m.start()] + s[j + 1:]


def fn_body(src, name, after=None, spec=False):
    src = strip_tests(strip_comments(src))
    start = src.index(after) if after else 0
    pat = (r"\bspec\s+fn\s+" if spec else r"\bfn\s+") + name + r"\b"
    ms = list(re.finditer(pat, src[start:]))
    if len(ms) != 1:
        raise Fail(f"fn {name}: found {len(ms)} definitions (want exactly 1)")
    m = ms[0]
    b = src.index("{", start + m.end())
    j = block_end(src, b)
    return src[b + 1:j].strip()


def strip_ghost(body):
    """Drop `#[cfg(verus_keep_ghost)] proof! { .. }` / `proof_decl! { .. }`
    blocks and `#[cfg_attr(verus_keep_ghost, verus_spec(..))]` loop specs:
    they are erased in the kernel build."""
    out = body
    while True:
        m = re.search(r"#\[cfg\(verus_keep_ghost\)\]\s*(proof!|proof_decl!)\s*\{", out)
        if not m:
            break
        j = block_end(out, m.end() - 1)
        out = out[:m.start()] + out[j + 1:]
    while True:
        m = re.search(r"#\[cfg_attr\(verus_keep_ghost,\s*verus_spec\(", out)
        if not m:
            break
        d, j = 0, m.start()
        while True:
            if out[j] == "[":
                d += 1
            elif out[j] == "]":
                d -= 1
                if d == 0:
                    break
            j += 1
        out = out[:m.start()] + out[j + 1:]
    if re.search(r"verus|proof|ghost|assume|admit", out):
        raise Fail("ghost code left in an extracted body")
    return out


# ---------------------------------------------------------------- expressions
TOK = re.compile(r"\s*(0x[0-9a-fA-F_]+|\d[\d_]*(?:u64|usize|i64)?|u64::MAX|[A-Za-z_]\w*|=~=|<=|>=|==|!=|&&|\|\||[-+*/%<>!&(),.\[\]{};=@])")
PREC = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3, "=~=": 3, "+": 5, "-": 5}
CMP = {"==", "!=", "<", ">", "<=", ">="}
U64MAX = str(2 ** 64 - 1)


class Expr:
    def __init__(self, src, names, calls, fields=None):
        toks = []
        pos = 0
        while pos < len(src):
            m = TOK.match(src, pos)
            if not m or m.end() == pos:
                if src[pos:].strip() == "":
                    break
                raise Fail(f"untranslatable Rust at {src[pos:pos + 40]!r}")
            toks.append(m.group(1))
            pos = m.end()
        self.t, self.i = toks, 0
        self.names, self.calls, self.fields = names, calls, fields or {}
        self.src = src

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def eat(self, x=None):
        tok = self.peek()
        if tok is None or (x is not None and tok != x):
            raise Fail(f"parse error in {self.src!r} at {tok!r} (want {x!r})")
        self.i += 1
        return tok

    def done(self):
        if self.peek() is not None:
            raise Fail(f"trailing tokens in {self.src!r}: {self.t[self.i:]}")

    def args(self):
        self.eat("(")
        a = []
        if self.peek() != ")":
            a.append(self.expr())
            while self.peek() == ",":
                self.eat(",")
                a.append(self.expr())
        self.eat(")")
        return a

    def block(self):
        self.eat("{")
        e = self.expr()
        self.eat("}")
        return e

    def atom(self):
        tok = self.eat()
        if tok == "(":
            x = self.expr()
            if self.peek() == ",":
                xs = [x]
                while self.peek() == ",":
                    self.eat(",")
                    xs.append(self.expr())
                self.eat(")")
                return "(" + ", ".join(xs) + ")"
            self.eat(")")
            return x
        if tok == "!":
            return f"(!{self.postfix(self.atom())})"
        if tok == "-":
            return f"(-{self.postfix(self.atom())})"
        if tok == "&":
            return self.postfix(self.atom())
        if tok == "if":
            c = self.expr()
            a = self.block()
            self.eat("else")
            b = self.expr() if self.peek() == "if" else self.block()
            return f"(if {c} then {a} else {b})"
        if tok == "u64::MAX":
            return U64MAX
        if re.fullmatch(r"0x[0-9a-fA-F_]+|\d[\d_]*(u64|usize|i64)?", tok):
            return str(int(re.sub(r"u64|usize|i64|_", "", tok), 0))
        if tok in ("true", "false"):
            return tok
        if tok == "None":
            return "none"
        if tok in ("Some", "Ok"):
            (a,) = self.args()
            return f"({'some' if tok == 'Some' else '.ok'} {a})"
        if tok == "Err":
            (a,) = self.args()
            if not a.startswith("(-"):
                raise Fail("Err without a negated errno")
            return f"(.error {a[2:-1]})"
        if tok == "self":
            self.eat(".")
            f = self.eat()
            key = "self." + f
            if self.peek() == "[":
                self.eat("[")
                ix = self.expr()
                self.eat("]")
                key += "[" + ix + "]"
            x = self.fields.get(key)
            if x is None:
                raise Fail(f"unknown field {key} in {self.src!r}")
            return self.postfix(x)
        if not re.fullmatch(r"[A-Za-z_]\w*", tok):
            raise Fail(f"unexpected token {tok!r} in {self.src!r}")
        if self.peek() == "(":
            fn = self.calls.get(tok)
            if fn is None:
                raise Fail(f"call to {tok} is outside the extracted subset")
            a = self.args()
            return "(" + fn + " " + " ".join(a) + ")"
        x = self.names.get(tok)
        if x is None:
            raise Fail(f"unknown name {tok!r} in {self.src!r}")
        return self.postfix(x)

    def postfix(self, x):
        while True:
            if self.peek() == "." and self.peek(1) == "len" and self.peek(2) == "(":
                self.eat("."); self.eat("len"); self.eat("("); self.eat(")")
                x = f"{x}.length"
            elif self.peek() == "." and self.peek(1) == "subrange":
                self.eat("."); self.eat("subrange")
                lo, hi = self.args()
                if lo != "0":
                    raise Fail("subrange must start at 0")
                x = f"({x}.take {hi})"
            elif self.peek() == "[":
                self.eat("[")
                ix = self.expr()
                self.eat("]")
                x = f"({x}.getD {ix} 0)"
            elif self.peek() == "as" and self.peek(1) == "int":
                self.eat("as"); self.eat("int")
            elif self.peek() == "@":
                self.eat("@")
            else:
                return x

    def expr(self, minp=0):
        lhs = self.postfix(self.atom())
        while True:
            op = self.peek()
            if op not in PREC or PREC[op] < minp:
                return lhs
            self.eat(op)
            rhs = self.expr(PREC[op] + 1)
            if op in CMP:
                lhs = f"(decide ({lhs} {op.replace('==', '=').replace('!=', '≠')} {rhs}))"
            elif op == "=~=":
                lhs = f"(decide ({lhs} = {rhs}))"
            else:
                lhs = f"({lhs} {op} {rhs})"


def expr(src, names, calls=None, fields=None):
    e = Expr(src, names, calls or {}, fields)
    x = e.expr()
    e.done()
    return x


# ----------------------------------------------------------------- statements
def stmts(body):
    """Split a body into top-level statements (`;`-terminated or blocks)."""
    out, d, cur = [], 0, ""
    i = 0
    while i < len(body):
        ch = body[i]
        cur += ch
        if ch in "{(":
            d += 1
        elif ch in "})":
            d -= 1
            if d == 0 and ch == "}" and re.match(r"\s*(if|while)\b", cur) and not re.match(r"\s*else\b", body[i + 1:]):
                out.append(cur.strip()); cur = ""
        elif ch == ";" and d == 0:
            out.append(cur.strip()[:-1].strip()); cur = ""
        i += 1
    if cur.strip():
        out.append(cur.strip())
    return out


def seq(body, names, calls, fields, state, ret):
    """Statement list -> Lean. `state` = {field: lean var} threaded through
    `self.f = e;` updates; `ret(x)` wraps a returned value with the state."""
    names = dict(names)
    fields = dict(fields)
    ss = stmts(body)
    if not ss:
        raise Fail("empty body")
    lines = []
    closes = 0
    for k, s in enumerate(ss):
        last = k == len(ss) - 1
        m = re.fullmatch(r"if\s+(.+?)\s*\{\s*return\s+(.+?);?\s*\}", s, re.S)
        if m:
            c = expr(m.group(1), names, calls, fields)
            lines.append(f"if {c} then {ret(expr(m.group(2), names, calls, fields))} else")
            continue
        m = re.fullmatch(r"let\s+(\w+)\s*=\s*(.+)", s, re.S)
        if m and not last:
            v = m.group(1)
            lines.append(f"let {v} := {expr(m.group(2), names, calls, fields)}")
            names[v] = v
            continue
        m = re.fullmatch(r"self\.(\w+)\s*=\s*(.+)", s, re.S)
        if m and not last:
            f = m.group(1)
            if f not in state:
                raise Fail(f"assignment to untracked field self.{f}")
            lines.append(f"let {state[f]}' := {expr(m.group(2), names, calls, fields)}")
            fields["self." + f] = state[f] + "'"
            continue
        if last:
            m = re.fullmatch(r"return\s+(.+)", s, re.S)
            lines.append(ret(expr(m.group(1) if m else s, names, calls, fields), fields))
            break
        raise Fail(f"unsupported statement {s!r}")
    return "\n  ".join(lines)


# --------------------------------------------------------------------- items
def gen():
    k = lambda f: open(os.path.join(KSRC, f)).read()
    L = ["/-! GENERATED by scripts/isolation_ops_lean.py --write from",
         "crates/kernel/src/{quota_step,mount_path,tenant_roots,pid_space,cpu_acct}.rs.",
         "Do not edit. `RustIsolation.lean` runs its tenant syscalls on these",
         "definitions, so a semantic change to the Rust breaks the Lean proofs",
         "(scripts/verify-isolation-lean.sh mutants). -/", "",
         "namespace FormLang.RustIsolationGen", "",
         "def EINVAL : Nat := 22", "def EBUSY : Nat := 16", ""]
    q = k("quota_step.rs")
    nm = {"used": "used", "n": "n", "max": "max"}
    L.append("/-- `quota_step::charge_step` (extracted). -/")
    L.append("def chargeStep (used n max : Nat) : Option Nat :=\n  " + expr(fn_body(q, "charge_step"), nm))
    L.append("")
    L.append("/-- `quota_step::uncharge_step` (extracted). -/")
    L.append("def unchargeStep (used n : Nat) : Option Nat :=\n  " + expr(fn_body(q, "uncharge_step"), nm))
    L.append("")
    mp = strip_comments(k("mount_path.rs"))
    isr = fn_body(mp, "is_root", spec=True)
    L.append("/-- `mount_path::is_root` (extracted). -/")
    L.append("def isRoot (s : List Nat) : Bool :=\n  " + expr(isr, {"s": "s"}))
    L.append("")
    L.append("/-- `mount_path::under_spec` (extracted; `is_under_bytes` is verified to equal it). -/")
    L.append("def underSpec (path pre : List Nat) : Bool :=\n  "
             + expr(fn_body(mp, "under_spec", spec=True), {"path": "path", "prefix": "pre"}, {"is_root": "isRoot"}))
    L.append("")
    # tenant_roots::admit: the guard, then the one scan loop, then the push.
    tr = strip_ghost(fn_body(k("tenant_roots.rs"), "admit"))
    m = re.fullmatch(
        r"if\s+(?P<g>.+?)\s*\{\s*return\s+Err\(-EINVAL\);\s*\}\s*"
        r"let mut i = 0;\s*while i < self\.roots\.len\(\) \{\s*let busy = (?P<b>.+?);\s*"
        r"if busy \{\s*return Err\(-EBUSY\);\s*\}\s*i \+= 1;\s*\}\s*"
        r"self\.tenants\.push\(tenant\);\s*self\.roots\.push\(root\);\s*Ok\(\(\)\)", tr, re.S)
    if not m:
        raise Fail("tenant_roots::admit: body outside the extracted shape (guard; scan; push both)")
    calls = {"is_normalized_bytes": "norm", "is_under_bytes": "underSpec"}
    g = expr(m.group("g"), {"root": "root"}, calls)
    b = expr(m.group("b"), {"root": "root", "tenant": "tenant", "i": "i"}, calls,
             {"self.tenants[i]": "e.1", "self.roots[i]": "e.2"})
    L.append("/-- `tenant_roots::TenantRoots::admit` (extracted): the registry is the")
    L.append("list of `(tenant, root)` pairs; `norm` is `is_normalized_bytes`. -/")
    L.append("def admitRoot (norm : List Nat → Bool) (reg : List (Nat × List Nat)) (tenant : Nat)")
    L.append("    (root : List Nat) : Except Nat (List (Nat × List Nat)) :=")
    L.append(f"  if {g} then .error EINVAL\n  else if reg.any (fun e => {b}) then .error EBUSY\n"
             f"  else .ok (reg ++ [(tenant, root)])")
    L.append("")
    ps = strip_comments(k("pid_space.rs"))
    for c, lean in (("PID_BASE", "pidBase"), ("PID_LAST", "pidLast")):
        mm = re.findall(r"pub const " + c + r": i64 = ([\d_]+);", ps)
        if len(mm) != 1:
            raise Fail(f"pid_space::{c} not a single i64 literal")
        L.append(f"/-- `pid_space::{c}` (extracted). -/")
        L.append(f"def {lean} : Nat := {int(mm[0].replace('_', ''))}")
        L.append("")
    al = fn_body(ps, "alloc", after="impl PidSpace")
    L.append("/-- `pid_space::PidSpace::alloc` (extracted): (id, next counter). -/")
    L.append("def pidAlloc (next : Nat) : Option Nat × Nat :=\n  "
             + seq(al, {"PID_LAST": "pidLast"}, {}, {"self.next": "next"}, {"next": "next"},
                   lambda x, f=None: f"({x}, {(f or {}).get('self.next', 'next')})"))
    L.append("")
    ca = strip_comments(k("cpu_acct.rs"))
    body = fn_body(ca, "charge_step")
    L.append("/-- `cpu_acct::charge_step` (extracted): bill `now - since` (0 if the clock")
    L.append("reads earlier), saturating at `u64::MAX`. -/")
    L.append("def cpuCharge (acc since now : Nat) : Nat :=\n  "
             + seq(body, {"acc": "acc", "since": "since", "now": "now"}, {}, {}, {}, lambda x, f=None: x))
    L.append("")
    body = fn_body(ca, "stat_step")
    L.append("/-- `cpu_acct::stat_step` (extracted): one `cpu.stat` read, (user, system). -/")
    L.append("def statStep (pu ps usage sys : Nat) : Nat × Nat :=\n  "
             + seq(body, {"pu": "pu", "ps": "ps", "usage": "usage", "sys": "sys"}, {}, {}, {}, lambda x, f=None: x))
    L.append("")
    L.append("end FormLang.RustIsolationGen")
    return "\n".join(L) + "\n"


def main():
    try:
        got = gen()
    except (Fail, OSError, ValueError) as e:
        print(f"isolation-ops: FAIL {e}", file=sys.stderr)
        return 2
    if "--write" in sys.argv:
        open(OUT, "w").write(got)
        print(f"wrote {OUT}")
        return 0
    if not os.path.exists(OUT) or open(OUT).read() != got:
        print("isolation-ops: DRIFT: RustIsolationGen.lean is not what the Rust generates.\n"
              "  Re-check RkProofs.RustIsolation (lake build), then rerun scripts/isolation_ops_lean.py --write.",
              file=sys.stderr)
        return 1
    print("isolation-ops: no drift")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
