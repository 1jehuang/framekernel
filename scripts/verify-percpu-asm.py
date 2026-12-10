#!/usr/bin/env python3
"""Translation validation of the per-CPU identity asm (percpu.rs) in the built image.

`cpu_id()` is #[inline], so its `rdtscp` is copied into every caller. This
script disassembles the whole built UEFI image and checks every copy, plus
every IA32_TSC_AUX write, against the contract the SAFETY comments rely on:

  F. The RDTSCP-supported flag F is written exactly once in the image, by the
     BSP path `cpuid(0x8000_0001)`; F = (edx >> 27) & 1 (CPUID RDTSCP bit).
  R. Every `rdtscp` executes only when F != 0: it is immediately preceded by
     `movzx r32, byte [F]; test r8,r8; je <skip>` (fall-through = F set).
  C. Every `rdtscp` result (ecx = IA32_TSC_AUX) is clamped before any use:
     the next instructions are `cmp ecx,MAX; mov R,MAX; cmovb R,ecx` (or the
     branch form `cmp ecx,MAX; ja L`, after which raw copies count as clamped
     only on the unsigned not-above edge and must die unused on the other) with
     MAX = MAX_CPUS - 1 (read from percpu.rs / tlb.rs) and R != rcx, and the
     raw rcx is dead afterwards on every path (written, or killed by a call /
     ret / trap, before any read). So every cpu_id() value is < MAX_CPUS.
  W. Every `wrmsr` whose ecx is 0xC000_0103 (TSC_AUX) is guarded by F (as R)
     and has edx = 0 (the MSR's reserved high half); at least one exists.

Guards and constants are established by backward reaching-definition
analysis over direct jumps (fails closed at function entries and indirect
jumps); stale copies of the raw value at a call are followed into the callee.
One source-pinned exception: the AP idle hook `call rax; sti; hlt` is a
`fn()` (no argument registers read).
An indirect `call rax` loaded from a function-pointer slot (the AP idle
hook) is followed into every function the image ever stores into that slot
(`lea reg,[rip+F]; mov [rip+S],reg`); axiom: no pointer to S escapes.
  N. No other instruction reads TSC_AUX (no `rdpid`, no rdmsr of 0xC000_0103).

Axioms (hardware, stated not proved): RDTSCP returns IA32_TSC_AUX[31:0] in
ecx; WRMSR to TSC_AUX with edx=0 cannot fault when CPUID reports RDTSCP.

usage: scripts/verify-percpu-asm.py [--build] [--selftest] [EFI]
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target/x86_64-unknown-uefi/release")
RCX = r"\b(rcx|ecx|cx|cl|ch)\b"
TSC_AUX = 0xC0000103


class Fail(Exception):
    pass


def need(c, msg):
    if not c:
        raise Fail(msg)


def max_cpus():
    t = open(os.path.join(ROOT, "crates/hal/src/tlb.rs")).read()
    p = open(os.path.join(ROOT, "crates/hal/src/percpu.rs")).read()
    need("(aux as usize).min(MAX_CPUS - 1)" in p or "percpu_id::id_from_aux(aux)" in p,
         "percpu cpu_id clamp changed in source")
    m = re.search(r"pub const MAX_CPUS: usize = (\d+);", t)
    need(m, "MAX_CPUS not found")
    return int(m.group(1)) - 1


def disasm(efi):
    out = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", efi],
                         capture_output=True, text=True, check=True).stdout
    ins = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
        if m:
            ins.append((int(m.group(1), 16), re.sub(r"\s+", " ", m.group(2).strip())))
    return ins


def target(t):
    m = re.search(r"\b(?:j\w+|call) (?:0x)?([0-9a-f]+)$", t)
    return int(m.group(1), 16) if m else None


def rip_addr(t):
    m = re.search(r"# 0x([0-9a-f]+)", t)
    return int(m.group(1), 16) if m else None


REG64 = {}
for _i, _r in enumerate(["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"]):
    _b = _r[1:]
    for _n in (_r, "e" + _b, _b):
        REG64[_n] = _r
for _r8, _r in [("al", "rax"), ("ah", "rax"), ("bl", "rbx"), ("bh", "rbx"), ("cl", "rcx"),
                ("ch", "rcx"), ("dl", "rdx"), ("dh", "rdx"), ("sil", "rsi"), ("dil", "rdi"),
                ("bpl", "rbp"), ("spl", "rsp")]:
    REG64[_r8] = _r
for _k in range(8, 16):
    for _s in ("", "d", "w", "b"):
        REG64[f"r{_k}{_s}"] = f"r{_k}"
CALLER_SAVED = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}  # Win64 (UEFI target)
WRITE_ONLY = ("mov", "movzx", "movsx", "movsxd", "lea", "pop", "setb", "setae", "sete", "setne")
NO_WRITE = ("cmp", "test", "push", "bt")


def regs(s):
    return [REG64[w] for w in re.findall(r"\b([a-z0-9]+)\b", s) if w in REG64]


PREDS = {}
HOOK_USED = set()  # slots resolved on a path carrying raw TSC_AUX
IDLE_HOOK_NOARGS = "let f: fn() = unsafe { core::mem::transmute(h) };" in open(
    os.path.join(ROOT, "crates/hal/src/percpu.rs")).read()
CALL_TARGETS = set()


def preds_of(ins, idx):
    if not PREDS:
        for k, (a, t) in enumerate(ins):
            op = t.partition(" ")[0]
            if op.startswith("j"):
                tg = target(t)
                if tg in idx:
                    PREDS.setdefault(idx[tg], []).append(k)
            if op == "call" and target(t) is not None:
                CALL_TARGETS.add(target(t))
            if k + 1 < len(ins) and op not in ("jmp", "ret", "ud2", "int3"):
                PREDS.setdefault(k + 1, []).append(k)
    return PREDS


def reaching_defs(ins, i, reg, budget=600):
    """Texts of every instruction that last writes `reg` (64-bit family) on a
    backward path into ins[i]; None if some path reaches a function entry,
    an indirect jump, or a call that clobbers `reg` (Win64 ABI axiom: calls
    preserve callee-saved registers)."""
    preds = PREDS
    found, seen, work = set(), set(), [i]
    while work:
        j = work.pop()
        ps = preds.get(j)
        if not ps:
            # Alignment padding after an unconditional jump is unreachable;
            # anything else without a direct predecessor is an entry.
            if re.match(r"((data16|cs) )*nop\b|xchg ax,ax$", ins[j][1]) and ins[j][0] not in CALL_TARGETS:
                continue
            return None
        for p in ps:
            if budget <= 0:
                return None
            budget -= 1
            if p in seen:
                continue
            seen.add(p)
            t = ins[p][1]
            op, _, args = t.partition(" ")
            if op in ("int3", "ret") or op == "jmp" and target(t) is None:
                return None
            if op.startswith("call"):
                if reg in CALLER_SAVED:
                    return None
                work.append(p)
                continue
            dst = args.partition(",")[0]
            if dst in REG64 and REG64[dst] == reg and op not in NO_WRITE:
                found.add(t)
                continue
            work.append(p)
    return found


def slot_targets(ins, i):
    """Callees of an indirect `call rax` whose every reaching rax definition
    loads one rip-relative slot S (the AP idle hook, an AtomicUsize). Every
    instruction in the image writing [rip+S] must be `mov`/`xchg` of a
    register whose reaching definitions are all `lea reg,[rip+F]` with F a
    known function; returns those F (None if any step is not of that form).
    Axiom: S is a private static, written only through these rip-relative
    stores (no pointer to it escapes)."""
    if ins[i][1] != "call rax":
        return None
    defs = reaching_defs(ins, i, "rax")
    slots = {rip_addr(d) for d in defs or ()}
    if not defs or len(slots) != 1 or not all(d.startswith("mov rax,QWORD PTR [rip+") for d in defs):
        return None
    S = slots.pop()
    fns = set()
    for k, (_a, t) in enumerate(ins):
        if rip_addr(t) != S:
            continue
        op, _, args = t.partition(" ")
        dst, _, src_ = args.split("#")[0].strip().partition(",")
        if "[" not in dst:
            continue  # a read of S
        if op not in ("mov", "xchg") or "[" in src_ or src_ not in REG64:
            return None
        for d in reaching_defs(ins, k, REG64[src_]) or {None}:
            m = d and re.fullmatch(r"lea \w+,\[rip\+0x[0-9a-f]+\]\s*# 0x([0-9a-f]+)", d)
            if not m:
                return None
            fns.add(int(m.group(1), 16))
    return fns or None


def const_before(ins, idx, i, reg):
    defs = reaching_defs(ins, i, reg)
    if not defs:
        return None
    vals = set()
    for t in defs:
        m = re.fullmatch(r"mov (\w+),(0x[0-9a-f]+|\d+)", t)
        if not (m and m.group(1) in (reg, "e" + reg[1:], reg + "d")):
            return None
        vals.add(int(m.group(2), 0))
    return vals.pop() if len(vals) == 1 else None


def aux_flow(ins, idx, targets, i0, MAX, budget=600, init=None, depth=0):
    """Abstract interpretation from rdtscp at ins[i0]: the TSC_AUX value (ecx)
    and its copies may only be compared with MAX and selected by the clamp
    cmov; every path must reach a point where no register holds a raw copy.
    Values: 'aux' (raw), 'clamp' (<= MAX), ('c', k) constant, None unknown."""
    work = [(i0 + 1, dict(init or {"rcx": "aux"}), None)]
    seen = set()
    while work:
        i, st, fl = work.pop()
        while True:
            need(budget > 0, f"rdtscp at {ins[i0][0]:#x}: analysis budget exhausted")
            budget -= 1
            if not any(v == "aux" for v in st.values()):
                break
            key = (i, tuple(sorted((k, str(v)) for k, v in st.items())), str(fl))
            if key in seen:
                break
            seen.add(key)
            a, t = ins[i]
            op, _, args = t.partition(" ")
            ops = [x.strip() for x in args.split(",")] if args else []
            live = {r for r, v in st.items() if v == "aux"}

            def val(o):
                if o in REG64:
                    r = REG64[o]
                    if r in st:
                        return st[r]
                    k = const_before(ins, idx, i0, r)
                    return ("c", k) if k is not None and r not in ("rcx",) else None
                if re.fullmatch(r"0x[0-9a-f]+|\d+", o):
                    return ("c", int(o, 0))
                return None
            if op in ("ret",):
                need("rax" not in live, f"raw TSC_AUX returned at {a:#x}")
                break
            if op in ("ud2", "int3", "hlt"):
                break
            if op.startswith("call"):
                args_live = live & {"rax", "rcx", "rdx", "r8", "r9"}  # rax: __chkstk-style
                if args_live:
                    # Stale copy in an argument register: the callee must not
                    # read it either (Win64 args rcx, rdx, r8, r9).
                    tg = target(t)
                    hooks = slot_targets(ins, i) if tg is None and depth < 3 else None
                    if hooks and all(h in idx for h in hooks):
                        HOOK_USED.update(rip_addr(d) for d in reaching_defs(ins, i, "rax"))
                        # Indirect call through a function-pointer slot: check
                        # every function ever stored there, as a direct callee.
                        for h in sorted(hooks):
                            aux_flow(ins, idx, targets, idx[h] - 1, MAX, 400,
                                     {r: "aux" for r in args_live}, depth + 1)
                        for r in CALLER_SAVED:
                            st[r] = None
                        i += 1
                        continue
                    if tg is None and IDLE_HOOK_NOARGS and [x[1] for x in ins[i + 1:i + 3]] == ["sti", "hlt"]:
                        # AP idle loop `call hook; sti; hlt`: the hook is a
                        # `fn()` (source-pinned), so it reads no argument regs.
                        for r in CALLER_SAVED:
                            st[r] = None
                        i += 1
                        continue
                    need(tg is not None and tg in idx and depth < 3,
                         f"raw TSC_AUX in {args_live} at unresolvable call {a:#x}")
                    aux_flow(ins, idx, targets, idx[tg] - 1, MAX, 400,
                             {r: "aux" for r in args_live}, depth + 1)
                for r in CALLER_SAVED:
                    st[r] = None
                i += 1
                continue
            if op.startswith("j"):
                tg = target(t)
                need(tg is not None and tg in idx, f"indirect/unknown jump at {a:#x}: {t}")
                if op == "jmp":
                    i = idx[tg]
                    continue
                taken, fall = dict(st), dict(st)
                if fl == ("cmp", MAX) and op in ("ja", "jbe", "jb", "jae"):
                    # Branch refinement of `cmp aux,MAX`: on the edge where
                    # aux <= MAX (unsigned) every raw copy is in range. The
                    # other edge keeps them raw (they must die unused).
                    ok = taken if op in ("jbe", "jb") else fall
                    for r, v in ok.items():
                        if v == "aux":
                            ok[r] = "clamp"
                work.append((idx[tg], taken, fl))
                st = fall
                i += 1
                continue
            if re.match(r"((data16|cs) )*nop\b", t):
                i += 1
                continue
            if op == "cmp" and len(ops) == 2 and ops[0] in REG64 and val(ops[0]) == "aux":
                k = val(ops[1])
                need(k and k[0] == "c", f"raw TSC_AUX compared with non-constant at {a:#x}: {t}")
                fl = ("cmp", k[1])
                i += 1
                continue
            if op in ("cmovb", "cmovae") and len(ops) == 2 and ops[0] in REG64 and ops[1] in REG64:
                d, s_ = val(ops[0]), val(ops[1])
                if "aux" in (d, s_):
                    ok = fl == ("cmp", MAX) and (
                        (op == "cmovb" and d == ("c", MAX) and s_ == "aux") or
                        (op == "cmovae" and d == "aux" and s_ == ("c", MAX)))
                    need(ok and not ops[0].endswith(("l", "w", "h")) and not re.fullmatch(r"[a-d]x|[sd]i|bp", ops[0]),
                         f"TSC_AUX select is not the MAX={MAX:#x} clamp at {a:#x}: {t} (flags {fl})")
                    st[REG64[ops[0]]] = "clamp"
                    i += 1
                    continue
            if op == "mov" and len(ops) == 2 and ops[0] in REG64 and ops[1] in REG64 and val(ops[1]) == "aux":
                need(not re.fullmatch(r".*[lhw]|[a-d]x|[sd]i|bp", ops[0]) or ops[0] in ("r8d",) or ops[0].endswith("d") or ops[0].startswith("e"),
                     f"partial copy of TSC_AUX at {a:#x}")
                st[REG64[ops[0]]] = "aux"
                i += 1
                continue
            wonly = op in WRITE_ONLY or (op == "imul" and len(ops) == 3)
            reads = regs(args) if not wonly else regs(",".join(ops[1:])) + [
                r for r in regs(ops[0]) if "[" in ops[0]]
            if ops and not wonly and op not in NO_WRITE and ops[0] in REG64 and \
                    re.fullmatch(r"(\w+)", ops[0]) and op in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]:
                st[REG64[ops[0]]] = ("c", 0)
                fl = None
                i += 1
                continue
            bad = set(reads) & live
            need(not bad, f"raw TSC_AUX ({bad}) used at {a:#x}: {t}")
            if ops and ops[0] in REG64 and op not in NO_WRITE:
                m = re.fullmatch(r"mov \w+,(0x[0-9a-f]+|\d+)", t)
                full = not re.fullmatch(r"[a-d][lh]|[a-d]x|[sd]il?|bpl?|r\d+[wb]", ops[0])
                st[REG64[ops[0]]] = ("c", int(m.group(1), 0)) if m and full else None
            fl = None if op not in ("mov", "lea", "push", "pop") and not op.startswith("cmov") else fl
            i += 1
    return True


FAMILY = {"eax": ("rax", "eax", "ax", "al", "ah"), "ecx": ("rcx", "ecx", "cx", "cl", "ch"),
          "edx": ("rdx", "edx", "dx", "dl", "dh"), "esi": ("rsi", "esi", "si", "sil"),
          "edi": ("rdi", "edi", "di", "dil")}


def inert(t, fam):
    """Neither writes flags nor writes a register of `fam` (scheduled filler)."""
    op, _, args = t.partition(" ")
    if op not in ("mov", "lea", "movzx", "movsxd", "nop"):
        return False
    dst = args.partition(",")[0]
    return not any(re.fullmatch(r, dst) for r in fam)


def flag_tested(ins, j, i, flag):
    """ins[j] is a branch whose flags come from `test r8,r8` where r was
    loaded by `movzx r32,BYTE PTR [F]` on every reaching path."""
    k = j - 1
    while k > j - 6 and not ins[k][1].startswith("test ") and inert(ins[k][1], ()):
        k -= 1
    m = re.fullmatch(r"test (\w+),(\w+)", ins[k][1])
    fam = next((f for f in FAMILY.values() if m and m.group(1) == m.group(2) and m.group(1) in f), None)
    need(fam, f"guard test mismatch before {ins[i][0]:#x}: {ins[k][1]}")
    defs = reaching_defs(ins, k, REG64[m.group(1)])
    ok = defs and all(
        (mm := re.fullmatch(r"movzx (\w+),BYTE PTR \[rip\+0x[0-9a-f]+\] # 0x[0-9a-f]+", d))
        and mm.group(1) in fam and rip_addr(d) == flag for d in defs)
    need(ok, f"not guarded by RDTSCP flag at {ins[i][0]:#x}: {defs}")


def guarded(ins, i, flag, idx=None):
    """Every predecessor of ins[i] (through inert filler) is the F != 0 edge
    of a branch on `movzx r,[F]; test r8,r8`: fall-through of `je` or the
    taken edge of `jne`."""
    preds = PREDS
    work, seen = [i], set()
    while work:
        k = work.pop()
        ps = preds.get(k)
        need(ps, f"guard: no predecessor for {ins[k][0]:#x}")
        for p in ps:
            if p in seen:
                continue
            seen.add(p)
            t = ins[p][1]
            if t.startswith("je ") and p + 1 == k:
                flag_tested(ins, p, i, flag)
            elif t.startswith("jne ") and target(t) == ins[k][0]:
                flag_tested(ins, p, i, flag)
            elif inert(t, ()) and k == p + 1:
                work.append(p)
            else:
                raise Fail(f"guard branch missing before {ins[i][0]:#x}: {t}")


def check(ins, MAX):
    idx = {a: k for k, (a, _t) in enumerate(ins)}
    PREDS.clear()
    CALL_TARGETS.clear()
    preds_of(ins, idx)
    targets = {target(t) for _a, t in ins if t.startswith("j") or t.startswith("call")}
    # F
    stores = [k for k, (_a, t) in enumerate(ins)
              if t.startswith("mov BYTE PTR [rip+") and k >= 4 and
              any(x[1] == "cpuid" for x in ins[k - 6:k]) and
              any(x[1] == "mov eax,0x80000001" for x in ins[k - 8:k])]
    need(len(stores) == 1, f"RDTSCP flag store not unique: {len(stores)}")
    k = stores[0]
    flag = rip_addr(ins[k][1])
    w = [t for _a, t in ins[k - 8:k]]
    need("mov eax,0x80000001" in w and "shr edx,0x1b" in w and "and dl,0x1" in w
         and ins[k][1].endswith(",dl # 0x%x" % flag), f"flag store is not CPUID bit 27: {w}")
    others = [a for a, t in ins if rip_addr(t) == flag and not t.startswith("movzx")
              and a != ins[k][0]]
    need(not others, f"other writes/uses of RDTSCP flag: {[hex(x) for x in others]}")
    n_r = n_w = 0
    for i, (a, t) in enumerate(ins):
        if t == "rdtscp":
            n_r += 1
            guarded(ins, i, flag)
            aux_flow(ins, idx, targets, i, MAX)
        elif t == "wrmsr":
            ecx = None
            for j in range(i - 1, max(i - 8, 0), -1):
                tj = ins[j][1]
                if re.search(r"\b(ecx|rcx)\b,", tj.split(" ", 1)[-1] + ",") and tj.startswith("mov ecx,"):
                    ecx = tj
                    break
                if re.match(r"\w+ (ecx|rcx|cx|cl),", tj) or tj.startswith("call") or tj.startswith("j"):
                    break
            if ecx and ecx == f"mov ecx,{TSC_AUX:#x}":
                n_w += 1
                g = i
                while g > i - 6 and not ins[g - 1][1].startswith("je "):
                    g -= 1
                guarded(ins, g, flag)
                body = [ins[j][1] for j in range(g, i)]
                need("xor edx,edx" in body and not any(re.match(r"\w+ (edx|rdx|dx|dl)", x) and x != "xor edx,edx" for x in body),
                     f"TSC_AUX wrmsr at {a:#x}: edx not 0 ({body})")
        elif t.startswith("rdpid"):
            raise Fail(f"rdpid at {a:#x}")
        elif t == "rdmsr":
            need(ins[i - 1][1] != f"mov ecx,{TSC_AUX:#x}", f"rdmsr TSC_AUX at {a:#x}")
    need(n_r > 0 and n_w >= 1, f"expected rdtscp sites and TSC_AUX writes, got {n_r}/{n_w}")
    return n_r, n_w


def mutants(ins):
    def at(pred, f):
        k = next(i for i, (_a, t) in enumerate(ins) if pred(i, t))
        m = list(ins)
        f(m, k)
        return m
    r = lambda i, t: t == "rdtscp"
    yield "drop guard", at(r, lambda m, k: m.__setitem__(k - 2, (m[k - 2][0], "nop")))
    yield "bound 0x100", at(r, lambda m, k: m.__setitem__(k + 2, (m[k + 2][0], m[k + 2][1].replace("0xff", "0x100"))))
    yield "unclamped copy", at(r, lambda m, k: m.__setitem__(k + 3, (m[k + 3][0], m[k + 3][1].replace("cmovb", "mov"))))
    yield "raw rcx used", at(r, lambda m, k: m.insert(k + 1, (m[k][0] + 1, "add rdx,rcx")))
    yield "cmovae wrong bound", at(lambda i, t: t == "rdtscp" and ins[i + 3][1].startswith("cmovae"),
                                   lambda m, k: m.__setitem__(k + 2, (m[k + 2][0], m[k + 2][1].replace("0xff", "0x1ff"))))
    yield "clamp flipped", at(r, lambda m, k: m.__setitem__(k + 3, (m[k + 3][0], m[k + 3][1].replace("cmovb", "cmovae"))))
    w = lambda i, t: t == "wrmsr" and any(x[1] == f"mov ecx,{TSC_AUX:#x}" for x in ins[i - 4:i])
    yield "edx nonzero", at(w, lambda m, k: m.insert(k, (m[k][0] - 1, "mov edx,0x1"))) if any(w(i, t) for i, (_a, t) in enumerate(ins)) else None
    st = lambda i, t: t.startswith("mov BYTE PTR [rip+") and any(x[1] == "mov eax,0x80000001" for x in ins[max(i - 8, 0):i])
    yield "flag rewritten", at(st, lambda m, k: m.append((1 << 40, m[k][1].replace(",dl", ",al"))))
    yield "rdpid", ins + [(1 << 40, "rdpid rax")]
    jb = lambda i, t: t == "rdtscp" and ins[i + 2][1].startswith("ja ")
    if any(jb(i, t) for i, (_a, t) in enumerate(ins)):
        yield "branch clamp flipped", at(jb, lambda m, k: m.__setitem__(k + 2, (m[k + 2][0], m[k + 2][1].replace("ja ", "jb ", 1))))
        yield "branch clamp bound 0x100", at(jb, lambda m, k: m.__setitem__(k + 1, (m[k + 1][0], m[k + 1][1].replace("0xff", "0x100"))))
    S = set(HOOK_USED)  # from the unmutated check()
    hs = lambda i, t: rip_addr(t) in S and t.startswith("mov QWORD PTR [rip+") and ins[i - 1][1].startswith("lea rax,[rip+")
    if any(hs(i, t) for i, (_a, t) in enumerate(ins)):
        yield "hook slot non-function store", at(hs, lambda m, k: m.__setitem__(k - 1, (m[k - 1][0], "mov rax,rdx")))
        fs = {rip_addr(ins[i - 1][1]) for i, (_a, t) in enumerate(ins) if hs(i, t)}
        yield "hook callee reads rcx", at(lambda i, t: ins[i][0] in fs,
                                          lambda m, k: m.__setitem__(k, (m[k][0], "add rdx,rcx")))

def main():
    av = [a for a in sys.argv[1:] if not a.startswith("--")]
    rel = REL
    if "--build" in sys.argv:
        tdir = os.path.join(ROOT, "target/verify-entry-asm")
        subprocess.run(["rustup", "run", "stable", "cargo", "build", "--release", "-p", "boot-uefi",
                        "--target", "x86_64-unknown-uefi"], cwd=ROOT, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=tdir))
        rel = os.path.join(tdir, "x86_64-unknown-uefi/release")
    efi = av[0] if av else os.path.join(rel, "boot-uefi.efi")
    MAX = max_cpus()
    ins = disasm(efi)
    if "--selftest" in sys.argv:
        check(ins, MAX)  # the unmutated image must pass, or kills are vacuous
        bad = 0
        for name, m in mutants(ins):
            if m is None:
                continue
            try:
                check(m, MAX)
                print(f"  SURVIVED {name}")
                bad += 1
            except Fail as e:
                print(f"  killed   {name}: {e}")
        print(f"verify-percpu-asm selftest: {bad} surviving mutant(s)")
        sys.exit(1 if bad else 0)
    try:
        n_r, n_w = check(ins, MAX)
    except Fail as e:
        print(f"verify-percpu-asm: FAIL {e}")
        sys.exit(1)
    print(f"verify-percpu-asm: OK {n_r} inlined rdtscp sites guarded+clamped (< {MAX + 1}), "
          f"{n_w} TSC_AUX writes guarded with edx=0 [{efi}]")


if __name__ == "__main__":
    main()
