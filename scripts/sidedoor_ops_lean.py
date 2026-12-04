"""Statement-level Rust -> Lean translator for sidedoor.rs side-door operations.

Imported by sidedoor-lean-extract.py. Emits Lean `def`s in the monad `M` of
form-lang `FormLang/RustRuntime.lean`. Accepts a fixed subset and dies on
anything else (fail closed). Subset:

  stmt := let mut i = 0; while i < N { stmt* i += 1; }
        | if COND { stmt* } [else { stmt* }]
        | return Err(-E); | return Ok(V);
        | self.check(cap, X, R)?; | b.charge(E)?;
        | m.CALL(..)[?]; | let x = m.CALL(..)?; | FN(m, d[, ..]);
        | PLACE = E; | PLACE += E; | PLACE -= E;
        | match vis { Public => {} Private(t) if t == X => {} Private(_) => return Err(-E), }
        | match self.used.checked_add(n) { Some(u) if u <= self.max => { self.used = u; Ok(()) } _ => Err(-E), }
  tail := Ok(()) | Ok(true|false) | Ok(SnapToken {..}) | Ok(tok.rng.thaw()) | linux_run(m, LinuxOp::V { f }, base)
"""
import re

WIDTH = {
    ("dom", "aware_threads"): "U32",
    ("dom", "unaware_threads"): "U32",
    ("dom", "pending"): "U64",
    ("bud", "used"): "U64",
    ("kern", "root_gen"): "U64",
    ("kern", "next_mint"): "U64",
}
CALLS = {
    "map_4k": "map4k",
    "unmap_4k": "unmap4k",
    "protect_4k": "protect4k",
    "fresh_frame": "freshFrame",
    "flush": "flush",
    "copy_bytes": "copyBytes",
    "switch_root": "switchRoot",
}
LEAN_NAME = {
    "drain": "drain",
    "on_enter_user": "onEnterUser",
    "on_tenant_switch": "onTenantSwitch",
    "add_thread": "addThread",
    "become_aware": "becomeAware",
    "snapshot": "snapshot",
    "restore": "restore",
    "cas_map": "casMap",
    "batch_map": "batchMap",
    "unmap_deferred": "unmapDeferred",
    "charge": "budgetCharge",
    "linux_run": "linuxRunM",
}
ERRNO = {"EPERM", "ENOENT", "EINVAL", "EDQUOT"}


class Fail(Exception):
    pass


def block_after(src, start):
    i = src.index("{", start)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i + 1 : j], j + 1
    raise Fail("unbalanced")


class Fn:
    def __init__(self, name, params, ret, body, self_role):
        self.name, self.params, self.ret, self.body = name, params, ret, body
        self.roles = {}  # rust var -> state field (dom/bud/kern/meter)
        self.args = []  # (lean name, lean type)
        if self_role:
            self.roles["self"] = self_role
        for p in params:
            p = p.strip()
            if not p or p in ("&mut self", "&self", "self"):
                continue
            n, t = [x.strip() for x in p.split(":", 1)]
            if "Mapper" in t:
                self.roles[n] = "meter"
            elif t.endswith("Domain"):
                self.roles[n] = "dom"
            elif t.endswith("TenantBudget"):
                self.roles[n] = "bud"
            elif t.endswith("SandboxRng"):
                pass
            elif t == "&SideCap":
                self.args.append((n, "SideCap"))
            elif t == "&SnapToken":
                self.args.append((n, "Tok"))
            elif t == "Visibility":
                self.args.append((n, "Vis"))
            elif t == "&[u64]":
                self.args.append(("n" + n, "Nat"))
                self.slices = getattr(self, "slices", []) + [n]
            elif t in ("u64", "TenantId"):
                self.args.append((n, "Nat"))
            elif t == "bool":
                self.args.append((n, "Bool"))
            elif t == "LinuxOp":
                self.args.append((n, "LinuxOp"))
            else:
                raise Fail(f"{name}: param type {t}")
        self.slices = getattr(self, "slices", [])
        r = ret.strip()
        if r == "":
            self.lret = "Unit"
        elif r == "Result<(), i64>":
            self.lret = "Unit"
        elif r == "Result<bool, i64>":
            self.lret = "Bool"
        elif r == "Result<SnapToken, i64>":
            self.lret = "Tok"
        elif r == "Result<SandboxRng, i64>":
            self.lret = "Unit"
        else:
            raise Fail(f"{name}: return type {r}")

    # ------------------------------------------------------------ exprs
    def expr(self, e):
        e = " ".join(e.split())
        for s in self.slices:
            e = re.sub(rf"\b{s}\.len\(\)( as u64)?", f"n{s}", e)
        e = re.sub(r"\((\w+) as u64\)", r"\1", e)
        for v, role in self.roles.items():
            if role == "dom":
                e = re.sub(rf"\b{v}\.may_defer\(\)", "mayDefer (← get).dom.unaware_threads", e)
            if role in ("dom", "bud", "kern"):
                e = re.sub(rf"\b{v}\.(\w+)", rf"(← get).{role}.\1", e)
        e = re.sub(r"(?<![&])&(?![&])", "&&&", e)
        if re.search(r"[^\w\s.<>=!&|()+←*-]", e) or "::" in e:
            raise Fail(f"{self.name}: expression {e!r}")
        return e

    def place(self, p):
        m = re.fullmatch(r"(\w+)\.(\w+)", p.strip())
        if not m or self.roles.get(m.group(1)) not in ("dom", "bud", "kern"):
            raise Fail(f"{self.name}: place {p!r}")
        return self.roles[m.group(1)], m.group(2)

    # ------------------------------------------------------------ stmts
    def split_stmts(self, body):
        out, i = [], 0
        while True:
            rest = body[i:].lstrip()
            i = len(body) - len(rest)
            if not rest:
                return out
            m = re.match(r"(while|if|match) ", rest)
            if m:
                hdr_end = rest.index("{")
                inner, end = block_after(body, i)
                item = (m.group(1), rest[len(m.group(1)) + 1 : hdr_end].strip(), inner)
                i = end
                if m.group(1) == "if":
                    r2 = body[i:].lstrip()
                    if r2.startswith("else"):
                        j = len(body) - len(r2)
                        inner2, end2 = block_after(body, j)
                        item = ("ifelse", item[1], inner, inner2)
                        i = end2
                # optional trailing ';' or ','
                r3 = body[i:].lstrip()
                if r3[:1] in (";", ","):
                    i = len(body) - len(r3) + 1
                out.append(item)
                continue
            j = rest.find(";")
            if j < 0:
                out.append(("tail", rest.strip()))
                return out
            out.append(("stmt", rest[:j].strip()))
            i += j + 1

    def stmts(self, body, ind, tail_ok=True):
        lines = []
        items = self.split_stmts(body)
        counter = None
        for k, it in enumerate(items):
            kind = it[0]
            if kind == "while":
                m = re.fullmatch(r"(\w+) < (.+)", it[1])
                if not m or m.group(1) != counter:
                    raise Fail(f"{self.name}: while {it[1]}")
                inner = it[2].strip()
                if not re.search(rf"{counter} \+= 1;\s*$", inner):
                    raise Fail(f"{self.name}: loop must end with {counter} += 1")
                inner = re.sub(rf"{counter} \+= 1;\s*$", "", inner)
                lines.append(f"{ind}forN ({self.expr(m.group(2))}) fun {counter} => do")
                lines += self.stmts(inner, ind + "  ", False) or [f"{ind}  pure ()"]
                counter = None
            elif kind in ("if", "ifelse"):
                lines.append(f"{ind}if {self.expr(it[1])} then")
                lines += self.stmts(it[2], ind + "  ", False) or [f"{ind}  pure ()"]
                if kind == "ifelse":
                    lines.append(f"{ind}else")
                    lines += self.stmts(it[3], ind + "  ", False) or [f"{ind}  pure ()"]
            elif kind == "match":
                lines += self.match(it[1], it[2], ind)
            elif kind == "stmt":
                s = it[1]
                m = re.fullmatch(r"let mut (\w+) = 0", s)
                if m:
                    counter = m.group(1)
                    continue
                lines += self.stmt(s, ind)
            elif kind == "tail":
                if not tail_ok:
                    raise Fail(f"{self.name}: tail in block: {it[1]}")
                lines += self.tail(it[1], ind)
        return lines

    def ret_val(self, v):
        v = v.strip()
        if v == "()":
            return "()"
        if v in ("true", "false"):
            return v
        if v == "tok.rng.thaw()":
            return "()"
        m = re.fullmatch(r"SnapToken \{(.*)\}", v, re.S)
        if m:
            fields = dict(
                (a.strip(), b.strip())
                for a, b in (f.split(":", 1) for f in m.group(1).split(",") if f.strip())
            )
            if set(fields) != {"owner", "root_gen", "rng"}:
                raise Fail(f"{self.name}: SnapToken fields {fields}")
            return f"⟨{self.expr(fields['owner'])}, {self.expr(fields['root_gen'])}⟩"
        raise Fail(f"{self.name}: return value {v!r}")

    def err(self, e):
        m = re.fullmatch(r"-(\w+)", e.strip())
        if not m or (m.group(1) not in ERRNO and not m.group(1).isdigit()):
            raise Fail(f"{self.name}: errno {e!r}")
        return m.group(1)

    def stmt(self, s, ind):
        s = " ".join(s.split())
        m = re.fullmatch(r"return Err\((.*)\)", s)
        if m:
            return [f"{ind}throw {self.err(m.group(1))}"]
        m = re.fullmatch(r"return Ok\((.*)\)", s)
        if m:
            return [f"{ind}return {self.ret_val(m.group(1))}"]
        m = re.fullmatch(r"self\.check\((\w+), (.+), (R_[A-Z_]+)\)\?", s)
        if m:
            return [f"{ind}checkM {m.group(1)} ({self.expr(m.group(2))}) {m.group(3)}"]
        m = re.fullmatch(r"(\w+)\.charge\((.+)\)\?", s)
        if m and self.roles.get(m.group(1)) == "bud":
            return [f"{ind}budgetCharge ({self.expr(m.group(2))})"]
        m = re.fullmatch(r"(?:let \w+ = )?(\w+)\.(\w+)\((.*)\)\??", s)
        if m and self.roles.get(m.group(1)) == "meter":
            c = CALLS.get(m.group(2))
            if not c:
                raise Fail(f"{self.name}: mapper call {m.group(2)}")
            if c == "copyBytes":
                return [f"{ind}call (.copyBytes ({self.expr(m.group(3))}))"]
            return [f"{ind}call .{c}"]
        m = re.fullmatch(r"(\w+)\((\w+), (\w+)(?:, (.*))?\)", s)
        if m and m.group(1) in LEAN_NAME and self.roles.get(m.group(2)) == "meter" \
                and self.roles.get(m.group(3)) == "dom":
            extra = f" ({self.expr(m.group(4))})" if m.group(4) else ""
            return [f"{ind}{LEAN_NAME[m.group(1)]}{extra}"]
        m = re.fullmatch(r"([\w.]+) (\+|-)?= (.+)", s)
        if m:
            role, f = self.place(m.group(1))
            rhs = self.expr(m.group(3))
            cur = f"(← get).{role}.{f}"
            if m.group(2) == "+":
                w = WIDTH.get((role, f))
                if not w:
                    raise Fail(f"{self.name}: width of {role}.{f}")
                val = f"(← addC {w} {cur} ({rhs}))"
            elif m.group(2) == "-":
                val = f"(← subC {cur} ({rhs}))"
            else:
                val = f"({rhs})"
            return [f"{ind}let v ← pure {val}",
                    f"{ind}modify fun s => {{ s with {role} := {{ s.{role} with {f} := v }} }}"]
        raise Fail(f"{self.name}: statement {s!r}")

    def tail(self, t, ind):
        t = " ".join(t.split())
        m = re.fullmatch(r"Ok\((.*)\)", t)
        if m:
            return [f"{ind}return {self.ret_val(m.group(1))}"]
        m = re.fullmatch(r"linux_run\((\w+), LinuxOp::(\w+) \{ (\w+) \}, \w+\)", t)
        if m and self.roles.get(m.group(1)) == "meter":
            return [f"{ind}linuxRunM (.{m.group(2)} {self.expr(m.group(3))}) base"]
        if t.startswith("match "):
            raise Fail("match tail")
        return self.stmt(t, ind)

    def match(self, scrut, inner, ind):
        inner = " ".join(inner.split())
        if scrut == "vis":
            m = re.fullmatch(
                r"Visibility::Public => \{\} Visibility::Private\((\w+)\) if \1 == (.+?) => \{\} "
                r"Visibility::Private\(_\) => return Err\((-\w+)\),?", inner)
            if not m:
                raise Fail(f"{self.name}: vis match {inner!r}")
            return [f"{ind}match vis with",
                    f"{ind}| .Public => pure ()",
                    f"{ind}| .Private {m.group(1)} => if {m.group(1)} == {self.expr(m.group(2))} then pure () else throw {self.err(m.group(3))}"]
        m = re.fullmatch(r"self\.used\.checked_add\((\w+)\)", scrut)
        if m and self.roles.get("self") == "bud":
            mm = re.fullmatch(
                r"Some\((\w+)\) if \1 <= self\.max => \{ self\.used = \1; Ok\(\(\)\) \} _ => Err\((-\w+)\),?", inner)
            if not mm:
                raise Fail(f"{self.name}: checked_add match {inner!r}")
            n = m.group(1)
            return [f"{ind}let s ← get",
                    f"{ind}if s.bud.used + {n} < U64 ∧ s.bud.used + {n} ≤ s.bud.max then",
                    f"{ind}  set {{ s with bud := {{ s.bud with used := s.bud.used + {n} }} }}",
                    f"{ind}else throw {self.err(mm.group(2))}"]
        m = re.fullmatch(r"op", scrut)
        if m and self.name == "linux_run":
            out = [f"{ind}match op with"]
            for part in re.split(r"(?=LinuxOp::)", inner):
                part = part.strip().rstrip(",").strip()
                if not part:
                    continue
                pm = re.fullmatch(r"LinuxOp::(\w+) \{ (\w+) \} => (.*)", part)
                if not pm:
                    raise Fail(f"linux_run arm {part!r}")
                body = pm.group(3).strip()
                if body.startswith("{"):
                    body = body[1:-1]
                else:
                    body = body + ";"
                out.append(f"{ind}| .{pm.group(1)} {pm.group(2)} => do")
                out += self.stmts(body, ind + "    ", False) or [f"{ind}    pure ()"]
            return out
        raise Fail(f"{self.name}: match {scrut}")

    def lean(self):
        args = "".join(f" ({n} : {t})" for n, t in self.args)
        hdr = f"def {LEAN_NAME[self.name]}{args} : M {self.lret} := do"
        body = self.stmts(self.body, "  ")
        if self.lret == "Unit" and not any(l.strip().startswith("return") for l in body[-1:]):
            pass
        return "\n".join([hdr] + body)


def find_fn(src, name, self_role=None):
    if name == "charge":
        src = src[src.index("impl TenantBudget"):]
    m = re.search(r"\bpub (?:const )?fn " + name + r"\s*\((.*?)\)\s*(?:->\s*([^{]*))?\{", src, re.S)
    if not m:
        m = re.search(r"\bfn " + name + r"\s*\((.*?)\)\s*(?:->\s*([^{]*))?\{", src, re.S)
    if not m:
        raise Fail(f"fn {name} not found")
    body, _ = block_after(src, m.end() - 1)
    params = [p for p in re.split(r",(?![^<]*>)", m.group(1))]
    return Fn(name, params, m.group(2) or "", body, self_role)


ORDER = [
    ("charge", "bud"),
    ("linux_run", None),
    ("drain", None),
    ("on_enter_user", None),
    ("on_tenant_switch", None),
    ("add_thread", None),
    ("become_aware", None),
    ("snapshot", "kern"),
    ("restore", "kern"),
    ("cas_map", "kern"),
    ("batch_map", "kern"),
    ("unmap_deferred", "kern"),
]


def generate(src):
    out = []
    for name, role in ORDER:
        f = find_fn(src, name, role)
        out.append(f"/-- `{name}` (extracted). -/")
        out.append(f.lean())
        out.append("")
    for name, role in ORDER:
        lean = find_fn(src, name, role).lean()
        if lean.split(" ")[1] in PROG_OF:
            out.append(f"/-- Cost skeleton of `{name}` as a `Prog` (generated embedding). -/")
            out.append(embed(lean))
            out.append("")
    return "\n".join(out)


# ---- M -> Prog embedding (cost skeleton) ------------------------------------
# Re-expresses an emitted, state-independent `M` op as a `Prog MCall Unit`
# (Core.lean). Only `match`/`forN`/`call`/`return ()` are accepted; anything
# else (state reads, throws, ifs) fails closed. RustLink2 proves the M op and
# its Prog skeleton have equal cost (`*_embed`), so `rk.lcode` is extracted.
PROG_OF = {"linuxRunM": ("linuxRunP", "(op : LinuxOp)")}


def _tree(lines):
    root, stack = [], [(-1, None)]
    nodes = {id(root): root}
    cur = [(-1, root)]
    for ln in lines:
        if not ln.strip():
            continue
        ind = len(ln) - len(ln.lstrip())
        while cur[-1][0] >= ind:
            cur.pop()
        kids = []
        cur[-1][1].append((ln.strip(), kids))
        cur.append((ind, kids))
    return root


def _prog(items, ind):
    pad = " " * ind
    parts = []
    items = list(items)
    while items:
        text, kids = items.pop(0)
        if text == "return ()":
            if kids: raise Fail(f"embed: {text}")
            continue
        m = re.fullmatch(r"call (\.\w+|\(\.\w+ \(\w+\)\))", text)
        if m and not kids:
            parts.append(f"{pad}(.op {m.group(1)})"); continue
        m = re.fullmatch(r"forN \((\w+)\) fun \w+ => do", text)
        if m:
            parts.append(f"{pad}(.rep ({m.group(1)})\n{_prog(kids, ind + 2)})"); continue
        m = re.fullmatch(r"match (\w+) with", text)
        if m:
            arms = []
            if kids: raise Fail("embed: match body")
            while items and items[0][0].startswith("| "):
                at, ak = items.pop(0)
                am = re.fullmatch(r"\| (\.\w+ \w+) => do", at)
                if not am: raise Fail(f"embed: arm {at}")
                arms.append(f"{pad}  | {am.group(1)} =>\n{_prog(ak, ind + 4)}")
            parts.append(f"{pad}(match {m.group(1)} with\n" + "\n".join(arms) + ")"); continue
        raise Fail(f"embed: unsupported `{text}`")
    if not parts:
        return f"{pad}.skip"
    acc = parts[-1]
    for p in reversed(parts[:-1]):
        acc = f"{pad}(.seq\n{p}\n{acc})"
    return acc


def embed(lean_def):
    head, *body = lean_def.split("\n")
    m = re.match(r"def (\w+) .*: M Unit := do$", head)
    if not m or m.group(1) not in PROG_OF:
        raise Fail(f"embed: header {head}")
    if any(re.search(r"\bbase\b", b) for b in body):
        raise Fail("embed: body uses base")
    name, params = PROG_OF[m.group(1)]
    return f"def {name} {params} : Prog MCall Unit :=\n" + _prog(_tree(body), 2)
