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
    ("kernel", "sigmail.rs", "prove_take_only_own_unparks", "kani"),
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


# ---- Snapshot freeze/thaw/fork (proofs/lean/RkProofs/RustSnapshot.lean) ----
# Pinned statements (drift gate, as ISO_FACTS) PLUS a semantic extraction:
# the Rust bodies the Lean model executes are translated to Lean
# (RkProofs/RustSnapshotGen.lean), so a semantic mutant of the Rust code
# changes the Lean definitions and breaks the proofs, not just an `rfl`.
SNAP_FACTS = [
    ("kernel", "clock_resync.rs", "wsub", "def"),
    ("kernel", "clock_resync.rs", "wadd", "def"),
    ("kernel", "clock_resync.rs", "guest_mono", "sig"),
    ("kernel", "clock_resync.rs", "thaw_mono_lag", "sig"),
    ("kernel", "clock_resync.rs", "lemma_thaw_exact", "sig"),
    ("kernel", "clock_resync.rs", "lemma_chain_resumes", "sig"),
    ("kernel", "rng_core.rs", "step_spec", "def"),
    ("kernel", "rng_core.rs", "mix_spec", "def"),
    ("kernel", "rng_core.rs", "step", "sig"),
    ("kernel", "rng_core.rs", "reseed_mix", "sig"),
    ("kernel", "rng_core.rs", "lemma_never_converge", "sig"),
    ("kernel", "rng_core.rs", "lemma_mix_injective", "sig"),
    ("kernel", "rng_core.rs", "cancel", "def"),
    ("kernel", "rng_core.rs", "lemma_child_differs", "sig"),
    ("kernel", "snapshot.rs", "restore_owner_only_thaw", "kani"),
]

_PREC = {"||": 1, "&&": 2, "==": 3, "!=": 3, "|": 4, "^": 5, "&": 6, "<<": 7, ">>": 7,
         "+": 8, "-": 8, "*": 9, "/": 9, "%": 9}
_LEANOP = {"||": "||", "&&": "&&", "==": "==", "!=": "!=", "|": "|||", "^": "^^^", "&": "&&&",
           "<<": "<<<", ">>": ">>>", "+": "+", "-": "-", "*": "*", "/": "/", "%": "%"}
_PROJ = {"0": ".1", "1": ".2.1", "2": ".2.2.1", "3": ".2.2.2"}


def _toks(e):
    out = []
    for m in re.finditer(r"\s*(0x[0-9a-fA-F_]+|\d[\d_]*(?:u64)?|[A-Za-z_][A-Za-z_0-9]*|<<|>>|==|!=|&&|\|\||[-+*/%^&|!(),.])", e):
        out.append(m.group(1))
    if "".join(out) != re.sub(r"\s+", "", e):
        raise Fail(f"untranslatable Rust expression: {e!r}")
    return out


def rust_expr_to_lean(e, names, newtype=False):
    """Pure u64/bool Rust (or Verus spec) expression -> Lean (UInt64 wrapping
    arithmetic, fully parenthesised). `names` maps Rust paths to Lean names;
    `newtype` strips the `.0` of TenantId-style newtypes instead of
    projecting a 4-tuple. Anything outside the subset fails closed."""
    t = _toks(e)
    i = [0]

    def peek():
        return t[i[0]] if i[0] < len(t) else None

    def eat(x=None):
        tok = peek()
        if tok is None or (x is not None and tok != x):
            raise Fail(f"parse error in {e!r} at {tok!r} (want {x!r})")
        i[0] += 1
        return tok

    def args():
        eat("(")
        a = [expr(0)]
        while peek() == ",":
            eat(",")
            a.append(expr(0))
        eat(")")
        return a

    def atom():
        tok = eat()
        if tok == "(":
            x = expr(0)
            if peek() == ",":
                xs = [x]
                while peek() == ",":
                    eat(",")
                    if peek() == ")":
                        break
                    xs.append(expr(0))
                eat(")")
                return "(" + ", ".join(xs) + ")"
            eat(")")
            return x
        if tok == "!":
            return f"(!{atom()})"
        if re.fullmatch(r"0x[0-9a-fA-F_]+|\d[\d_]*(u64)?", tok):
            return str(int(tok.replace("_", "").replace("u64", ""), 0))
        if tok in ("true", "false"):
            return tok
        if tok in ("wadd", "wsub"):
            a, b = args()
            return f"({a} {'+' if tok == 'wadd' else '-'} {b})"
        if not re.fullmatch(r"[A-Za-z_]\w*", tok):
            raise Fail(f"unexpected token {tok!r} in {e!r}")
        base = tok
        while (peek() == "." and i[0] + 2 < len(t) + 1 and i[0] + 1 < len(t)
               and re.fullmatch(r"[A-Za-z_]\w*", t[i[0] + 1]) and (i[0] + 2 >= len(t) or t[i[0] + 2] != "(")):
            eat(".")
            base += "." + eat()
        x = names.get(base)
        if x is None:
            raise Fail(f"unknown name {base!r} in {e!r}")
        if peek() == "." and i[0] + 1 < len(t) and t[i[0] + 1] in _PROJ:
            eat(".")
            d = eat()
            x = x if newtype else f"{x}{_PROJ[d]}"
        # method calls: .wrapping_add(..) / .wrapping_sub(..)
        while peek() == "." :
            eat(".")
            meth = eat()
            (a,) = args()
            if meth == "wrapping_add":
                x = f"({x} + {a})"
            elif meth == "wrapping_sub":
                x = f"({x} - {a})"
            else:
                raise Fail(f"unsupported method {meth} in {e!r}")
        return x

    def expr(minp):
        lhs = atom()
        while True:
            op = peek()
            if op not in _PREC or _PREC[op] < minp:
                return lhs
            eat(op)
            rhs = expr(_PREC[op] + 1)
            lhs = f"({lhs} {_LEANOP[op]} {rhs})"

    r = expr(0)
    if peek() is not None:
        raise Fail(f"trailing tokens in {e!r}: {t[i[0]:]}")
    return r


def _fn_body(src, name, after=None):
    src = _strip_comments(src)
    start = src.index(after) if after else 0
    ms = list(re.finditer(r"\bfn\s+" + name + r"\b", src[start:]))
    if not ms:
        raise Fail(f"fn {name} not found")
    m = ms[0]
    b = src.index("{", start + m.end())
    if re.search(r"\bspec\s+fn\s+" + name + r"\b", src) or "decreases" in src[start + m.end():b]:
        b = src.index("\n{", start + m.end()) + 1 if "\n{" in src[start + m.end():b + 2] else b
    j = _block_end(src, b)
    return src[b + 1:j].strip()


def _lets_then(body, names, newtype=False):
    """`let (a, b, ..) = x; let y = e; ...; result` -> Lean `let` chain."""
    parts = [p.strip() for p in body.split(";")]
    out = []
    names = dict(names)
    for p in parts[:-1]:
        m = re.fullmatch(r"let\s+\(([\w\s,]+)\)\s*=\s*(\w+)", p)
        if m:
            vs = [v.strip() for v in m.group(1).split(",")]
            for v in vs:
                names[v] = v
            out.append(f"let ({', '.join(vs)}) := {rust_expr_to_lean(m.group(2), names)}")
            continue
        m = re.fullmatch(r"let\s+(\w+)\s*=\s*(.+)", p, re.S)
        if m:
            names[m.group(1)] = m.group(1)
            out.append(f"let {m.group(1)} := {rust_expr_to_lean(m.group(2), names, newtype)}")
            continue
        raise Fail(f"unsupported statement {p!r}")
    out.append(rust_expr_to_lean(parts[-1], names, newtype))
    return "\n  ".join(out)


def generate_snapshot(kernel_dir, repo_root):
    k = lambda f: open(os.path.join(kernel_dir, f)).read()
    gate = open(os.path.join(repo_root, "scripts/verify-verus.sh")).read()
    lean_gate_p = os.path.join(repo_root, "scripts/verify-snapshot-lean.sh")
    lean_gate = open(lean_gate_p).read() if os.path.exists(lean_gate_p) else ""
    L = ["/-! GENERATED by scripts/verus_facts_lean.py --snapshot --write from",
         "crates/kernel/src/{clock_resync,rng_core,rng,snapshot}.rs and",
         "linux_abi/tasks/live_snapshot.rs. Do not edit. `RustSnapshot.lean` proves",
         "its theorems about these definitions, so a semantic change to the Rust",
         "breaks the Lean proofs (scripts/verify-lean-link.sh mutants). -/",
         "", "namespace FormLang.RustSnapshotGen", "",
         "/-- `rng_core::St` (four u64 words). -/",
         "abbrev St := UInt64 × UInt64 × UInt64 × UInt64", ""]
    rc = k("rng_core.rs")
    L.append("/-- `rng_core::step_spec` (extracted). -/")
    L.append("def stepSpec (s : St) : St :=\n  " + _lets_then(_fn_body(rc, "step_spec"), {"s": "s"}))
    L.append("")
    L.append("/-- `rng_core::mix_spec` (extracted). -/")
    L.append("def mixSpec (s e : St) (epoch : UInt64) : St :=\n  "
             + _lets_then(_fn_body(rc, "mix_spec"), {"s": "s", "e": "e", "epoch": "epoch"}))
    L.append("")
    cr = k("clock_resync.rs")
    L.append("/-- `clock_resync::guest_mono` (extracted body). -/")
    L.append("def guestMono (host_ns mono_lag : UInt64) : UInt64 :=\n  "
             + rust_expr_to_lean(_fn_body(cr, "guest_mono"), {"host_ns": "host_ns", "mono_lag": "mono_lag"}))
    L.append("")
    L.append("/-- `clock_resync::thaw_mono_lag` (extracted body). -/")
    L.append("def thawMonoLag (src_lag frozen_ns now_ns : UInt64) : UInt64 :=\n  "
             + rust_expr_to_lean(_fn_body(cr, "thaw_mono_lag"),
                                 {"src_lag": "src_lag", "frozen_ns": "frozen_ns", "now_ns": "now_ns"}))
    L.append("")
    # live thaw: the real RK_SNAP_THAW syscall (gate + clock).
    ls = _strip_comments(k("linux_abi/tasks/live_snapshot.rs"))
    # Table wiring around the Verus-checked allocation. These are syntactic
    # guards, not a proof of lock scheduling or cleanup of the retired tree.
    if not re.fullmatch(r"self\.scope\s*\.alloc\(self\.retired, self\.entries\.len\(\), MAX_SNAPSHOTS\)",
                        _fn_body(ls, "allocate")):
        raise Fail("live_snapshot::allocate must pass this table's retirement and occupancy")
    if not re.match(r"let snaps = \{\s*let mut table = self\.snapshots\.lock\(\);\s*"
                    r"table\.retired = true;\s*table\.scope\.end_session\(\);\s*"
                    r"core::mem::take\(&mut table\.entries\)\s*\};", _fn_body(ls, "end_session")):
        raise Fail("live_snapshot::end_session must retire under lock before draining")
    lock = (r"let mut snaps = store\.snapshots\.lock\(\);\s*"
            r"let Some\(\(id, epoch\)\) = snaps\.allocate\(\) else \{\s*")
    for name, src, refusal in [
        ("freeze", ls, r"return SyscallAction::Return\(-ENOSPC\);"),
        ("import_inner", k("linux_abi/tasks/live_snapshot/image_io.rs"),
         r"close\(&mut tmpls\);\s*return Err\(-ENOSPC\);"),
    ]:
        body = _fn_body(src, name)
        guard = re.search(lock + refusal + r"\s*\};", body)
        if (not guard or body.count("snaps.allocate(") != 1 or body.count("snaps.entries.insert(") != 1
                or body.index("snaps.entries.insert(") < guard.end()):
            raise Fail(f"{name} must check table allocation before inserting a snapshot")
    # Translate only the two early returns. Reject unfamiliar control flow.
    alloc = _fn_body(k("snap_scope.rs"), "alloc")
    gate_match = re.fullmatch(
        r"if (retired \|\| )?count (>=|>) limit \{\s*return None;\s*\}\s*"
        r"if self\.next_id == u64::MAX \|\| self\.epoch == u64::MAX \{\s*return None;\s*\}\s*"
        r"let id = self\.next_id;\s*self\.next_id = id \+ 1;\s*Some\(\(id, self\.epoch\)\)", alloc)
    if not gate_match:
        raise Fail("unknown SnapScope::alloc body")
    retired = "retired || " if gate_match[1] else ""
    op = "≥" if gate_match[2] == ">=" else ">"
    L.append("/-- Extracted SnapScope::alloc refusal, before any counter update. -/")
    L.append("def allocDenied (retired : Bool) (count limit : Nat) (nextId epoch : UInt64) : Bool :=\n  "
             + retired + f"decide (count {op} limit) || nextId == 0xffffffffffffffff || epoch == 0xffffffffffffffff")
    L.append("")
    tb = _fn_body(ls, "thaw")
    # Match the live syscall prefix, not an unrelated resolver call later in thaw.
    if not re.match(r"let t0 = now_ns\(\);\s*let mut g = cur_proc\(\)\.lock\(\);\s*"
                    r"let mut s = SCHED\.lock\(\);\s*let Some\(cur\) = g\.as_mut\(\) else \{\s*"
                    r"return SyscallAction::Return\(-ENOSYS\);\s*\};\s*if let Err\(e\) = ensure_session\(cur, &mut s\) \{\s*return SyscallAction::Return\(e\);\s*\}\s*"
                    r"let Some\(store\) = s\.life\.snapshots\.clone\(\) else \{\s*"
                    r"return SyscallAction::Return\(-ENOSYS\);\s*\};\s*"
                    r"let snaps = store\.snapshots\.lock\(\);\s*let snap = match snaps\.resolve\(id, cur\.pid\) \{\s*"
                    r"Ok\(s\) => s,\s*Err\(e\) => return SyscallAction::Return\(e\),\s*\};", tb):
        raise Fail("live_snapshot::thaw must resolve in the current session for the current pid and propagate errors")
    if not re.fullmatch(r"let snap = self\.entries\.get\(&id\)\.ok_or\(-ENOENT\)\?;\s*"
                        r"if !crate::snap_scope::may_resolve\(snap\.owner, snap\.epoch, caller, self\.scope\.epoch\) \{\s*"
                        r"return Err\(-EPERM\);\s*\}\s*Ok\(snap\)", _fn_body(ls, "resolve")):
        raise Fail("live_snapshot::resolve must check the entry owner and epoch against the same store")
    args = {"owner": "owner", "caller": "caller", "epoch": "epoch", "cur_epoch": "current"}
    L.append("/-- Live resolver's production authorization predicate. -/")
    L.append("def liveMayResolve (owner caller : Nat) (epoch current : UInt64) : Bool :=\n  "
             + rust_expr_to_lean(_fn_body(k("snap_scope.rs"), "may_resolve"), args))
    L.append("")
    L.append("/-- The composed single-session machine specializes the gate to matching epochs. -/")
    L.append("def liveThawDeny (owner caller : Nat) : Bool := !liveMayResolve owner caller 0 0")
    L.append("")
    m = re.findall(r"child\.mono_lag\s*=\s*crate::clock::thaw_mono_lag\(([^;]*)\);", tb)
    if len(m) != 1:
        raise Fail("live_snapshot::thaw must set each clone's mono_lag by thaw_mono_lag exactly once")
    L.append("/-- `live_snapshot::thaw`: each clone's `mono_lag` (extracted call). -/")
    L.append("def liveThawLag (src_lag frozen now : UInt64) : UInt64 :=\n  thawMonoLag "
             + " ".join("(" + rust_expr_to_lean(a, {"src.mono_lag": "src_lag", "snap.frozen_mono_ns": "frozen",
                                                    "thaw_now": "now"}) + ")"
                        for a in m[0].split(",")))
    L.append("")
    if not re.search(r"let thaw_now = now_ns\(\);", tb):
        raise Fail("live_snapshot::thaw: thaw_now is not the host clock at thaw")
    # snapshot.rs gate
    sn = _strip_comments(k("snapshot.rs"))
    mb = _fn_body(sn, "may_thaw")
    m = re.fullmatch(r"match by \{\s*Requester::ControlPlane => (.+?),\s*Requester::Tenant\(t\) => (.+?),?\s*\}", mb, re.S)
    if not m:
        raise Fail("snapshot::may_thaw changed shape")
    nm = {"owner": "owner", "t": "t", "new_tenant": "new_tenant"}
    L.append("inductive Requester | controlPlane | tenant (t : Nat)")
    L.append("")
    L.append("/-- `snapshot::may_thaw` (extracted; `TenantId` = `Nat`). -/")
    L.append("def mayThaw (owner : Nat) : Requester → Nat → Bool\n"
             f"  | .controlPlane, new_tenant => {rust_expr_to_lean(m.group(1), nm, True)}\n"
             f"  | .tenant t, new_tenant => {rust_expr_to_lean(m.group(2), nm, True)}")
    L.append("")
    th = _fn_body(sn, "thaw", after="pub fn thaw(")
    L.append("/-- `snapshot::thaw` checks `may_thaw(snap.tenant, by, new_tenant)` first. -/")
    L.append("def thawGated : Bool := " + ("true" if re.match(
        r"if !may_thaw\(snap\.tenant, by, new_tenant\) \{\s*return Err\(", th) else "false"))
    L.append("")
    # rng.rs: reseed_on_fork / fork / FrozenRng::thaw / freeze
    rg = _strip_comments(k("rng.rs"))
    rb = _fn_body(rg, "reseed_on_fork")
    # Ghost counter compiled only for test/kani builds (not in the kernel):
    # drop exactly that block, and nothing else it could hide.
    rb, ng = re.subn(r"#\[cfg\(any\(test, kani\)\)\]\s*\{\s*self\.fresh_words = self\.fresh_words\.saturating_add\(\d+\);\s*\}", "", rb)
    if ng > 1:
        raise Fail("rng::reseed_on_fork: more than one ghost fresh_words block")
    # Project only legacy state. The output generator must reset first, even
    # though its success/failure belongs to the separate DRBG budget gate.
    reset = "let _ = self.reset_output(hal::rng::try_hardware_entropy_u64);"
    if not rb.strip().startswith(reset):
        raise Fail("rng::reseed_on_fork: missing strict output reset")
    rb = rb.strip()[len(reset):]
    seq = []
    for st in [x.strip() for x in rb.split(";") if x.strip()]:
        mm = re.fullmatch(r"self\.fork_epoch = (.+)", st, re.S)
        if mm:
            seq.append("let fork_epoch := " + rust_expr_to_lean(mm.group(1), {"self.fork_epoch": "fork_epoch"}))
        elif re.fullmatch(r"let e = \[\s*(hal::rng::hardware_entropy_u64\(\),?\s*){4}\]", st):
            pass  # fresh hardware entropy: the model's input `e` (H6)
        elif st == "rng_core::reseed_mix(&mut self.state, e, self.fork_epoch)":
            seq.append("let state := mixSpec state e fork_epoch")
        elif st == "let _ = self.next_u64()":
            seq.append("let state := stepSpec state")
        else:
            raise Fail(f"rng::reseed_on_fork: unsupported statement {st!r}")
    L.append("/-- `SandboxRng::reseed_on_fork` (legacy state only, after mandatory DRBG reset attempt;")
    L.append("`e` = the four `hardware_entropy_u64` words). -/")
    L.append("def reseedOnFork (state : St) (fork_epoch : UInt64) (e : St) : St × UInt64 :=\n  "
             + "\n  ".join(seq + ["(state, fork_epoch)"]))
    L.append("")
    copy = r"let mut (\w) = (?:Self|SandboxRng) \{\s*output: None,\s*remaining: 0,\s*state: self\.state,\s*fork_epoch: self\.fork_epoch,\s*(?:#\[cfg\(any\(test, kani\)\)\]\s*fresh_words: 0,\s*)?\};\s*"
    for fn, after, lean in (("fork", "pub fn fork(", "forkRng"), ("thaw", "pub fn thaw(&self) -> SandboxRng", "thawRng")):
        b = _fn_body(rg, fn, after=after)
        mm = re.fullmatch(copy + r"((?:\1\.reseed_on_fork\(\);\s*)*)\1", b)
        if not mm:
            raise Fail(f"rng::{fn} changed shape (copy, reseed_on_fork*, return)")
        n = mm.group(2).count("reseed_on_fork")
        e = "(state, fork_epoch)" if n == 0 else "reseedOnFork state fork_epoch e"
        if n > 1:
            raise Fail(f"rng::{fn}: {n} reseeds (model takes one entropy draw)")
        L.append(f"/-- `{'SandboxRng::fork' if fn == 'fork' else 'FrozenRng::thaw'}` (extracted). -/")
        L.append(f"def {lean} (state : St) (fork_epoch : UInt64) (e : St) : St × UInt64 :=\n  {e}")
        L.append("")
    fb = _fn_body(rg, "freeze")
    if not re.fullmatch(r"FrozenRng \{\s*state: self\.state,\s*fork_epoch: self\.fork_epoch,\s*\}", fb):
        raise Fail("rng::freeze is no longer a plain copy")
    # pinned statements
    L.append("/-- Verus/Kani statements the snapshot model rests on (pinned, extracted). -/")
    L.append("def snapshotFacts : List (String × String) := [")
    for i, (crate, f, name, kind) in enumerate(SNAP_FACTS):
        if kind == "kani":
            if f"kani:{f}:{name}" not in lean_gate:
                raise Fail(f"kani harness {f}::{name} has no mutant in verify-snapshot-lean.sh")
        else:
            root = os.path.join(repo_root, "crates", crate, "verus", f)
            if not os.path.exists(root) or f"../src/{f}" not in open(root).read():
                raise Fail(f"crates/{crate}/verus/{f} (Verus crate root) missing")
            if f"crates/{crate}/verus/{f}|" not in gate:
                raise Fail(f"{f} has no mutant in scripts/verify-verus.sh")
        s = _item(k(f), name, kind)
        s = s.replace("\\", "\\\\").replace('"', '\\"')
        L.append(f'  ("{f}::{name}", "{s}")' + ("," if i < len(SNAP_FACTS) - 1 else ""))
    L.append("]")
    L += ["", "end FormLang.RustSnapshotGen", ""]
    return "\n".join(L)


SNAP_LEAN = "proofs/lean/RkProofs/RustSnapshotGen.lean"


def _snap_main(root, ker):
    import sys
    out = os.environ.get("SNAPSHOT_LEAN_OUT", os.path.join(root, SNAP_LEAN))
    try:
        got = generate_snapshot(ker, root)
    except (Fail, OSError, ValueError) as e:
        print(f"snapshot-facts: FAIL {e}", file=sys.stderr)
        return 2
    if "--write" in sys.argv:
        open(out, "w").write(got)
        print(f"wrote {out}")
        return 0
    if not os.path.exists(out) or open(out).read() != got:
        print(f"snapshot-facts: DRIFT: {SNAP_LEAN} is not what the Rust snapshot/clock/rng code generates.\n"
              f"  Re-check RkProofs/RustSnapshot.lean (lake build), then rerun "
              f"scripts/verus_facts_lean.py --snapshot --write.", file=sys.stderr)
        return 1
    print("snapshot-facts: no drift")
    return 0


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
    if "--snapshot" in sys.argv:
        return _snap_main(root, ker)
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
