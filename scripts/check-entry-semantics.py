#!/usr/bin/env python3
"""Differential validation of verify-entry-asm.py's x86-64 semantics.

verify-entry-asm.py symbolically executes the built entry/exit stubs over a
hand-written instruction semantics. That semantics is the trusted base of the
entry-asm proof, so this script checks it against the real CPU: every
unprivileged instruction text that occurs in the built stubs (exact operands,
as disassembled) is executed natively on the host in a sandboxed register /
memory state, and also stepped by the model's own `Checker` from the same
state. Then:

  * every register / memory cell the model gives a concrete value (a pointer
    P(base, off), an integer, or a load of initial memory) must equal the CPU
    result;
  * every register the CPU changed and every byte the CPU wrote must be one
    the model wrote or havocked (a write the model misses is unsound: later
    reasoning would rely on a stale value);
  * every conditional branch form in the stubs is replayed after cmp/test of
    edge-case integer pairs and the model's `decide` must match the CPU.

Privileged or system-state instructions (swapgs, mov cr3, rdmsr, cli, clac,
xsave*, iretq, sysretq, call, jmp, ud2, gs:/rip-relative operands) cannot run
in user mode; they are listed as axioms in verify-entry-asm.py's docstring.

usage: scripts/check-entry-semantics.py [--selftest] EFI PDB
"""
import ctypes, importlib.util, mmap, os, random, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("vea", os.path.join(ROOT, "scripts/verify-entry-asm.py"))
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

GPR = V.GPR
MASK = V.MASK
CTX = 0x2000_0000          # register save area (fixed, < 2 GiB: disp32-addressable)
MEM = 0x2010_0000          # sandbox memory the stub's pointers point into
MEMSZ = 0x4000
PTR0 = 0x2000              # base offset of register pointers inside MEM
SKIP = re.compile(r"^(swapgs|cli|clac|cld|sti|rdmsr|wrmsr|iretq|sysretq|ret|call|jmp|ud2|lock|rep|"
                  r"fxsave64|fxrstor64|xsave64|xsavec64|xrstor64|j\w+)\b|cr\d|gs:|rip")

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]


def fixed_map(addr, size):
    p = libc.mmap(addr, size, 3, 0x22 | 0x100000, -1, 0)  # RW, PRIVATE|ANON|FIXED_NOREPLACE
    if p != addr:
        raise SystemExit(f"check-entry-semantics: cannot map {addr:#x}")


def build(snips):
    """Assemble one function per snippet: save host state, load GPRs from CTX,
    run the snippet, store GPRs + RFLAGS to CTX, restore host state."""
    out = [".intel_syntax noprefix", ".text"]
    for i, body in enumerate(snips):
        out += [f".globl f{i}", f"f{i}:", "push rbx", "push rbp", "push r12", "push r13", "push r14", "push r15",
                f"mov QWORD PTR ds:{CTX + 0x400:#x}, rsp"]
        out += [f"mov {r}, QWORD PTR ds:{CTX + 8 * k:#x}" for k, r in enumerate(GPR)]
        out += body
        out += [f"mov QWORD PTR ds:{CTX + 0x100 + 8 * k:#x}, {r}" for k, r in enumerate(GPR)]
        # The snippet may leave RSP anywhere: restore the host stack first.
        out += [f"mov rsp, QWORD PTR ds:{CTX + 0x400:#x}",
                "pop r15", "pop r14", "pop r13", "pop r12", "pop rbp", "pop rbx", "ret"]
    d = tempfile.mkdtemp()
    s, so = os.path.join(d, "s.s"), os.path.join(d, "s.so")
    open(s, "w").write("\n".join(out) + "\n")
    subprocess.run(["cc", "-shared", "-nostdlib", "-Wl,-z,noexecstack", "-o", so, s], check=True)
    lib = ctypes.CDLL(so)
    return [getattr(lib, f"f{i}") for i in range(len(snips))]


def rd(addr, n):
    return int.from_bytes(ctypes.string_at(addr, n), "little")


def wr(addr, n, v):
    ctypes.memmove(addr, (v & ((1 << (8 * n)) - 1)).to_bytes(n, "little"), n)


class Diff(Exception):
    pass


def model_step(txt, regs_ptr, init_mem):
    """Run the model on `txt; ret` from a state where register r holds
    P("M", regs_ptr[r]) (pointer) or the int itself."""
    got = {}

    def post(st, how):
        got["st"] = st

    sp = dict(init=None, post=post, exits={"ret"}, kbases={"M"}, call_seq=[],
              cr3_exit=lambda st, how: "K")
    c = V.Checker("diff", [(0, txt), (1, "ret")], sp)
    st = V.St()
    st.if0 = st.df0 = True
    for r in GPR:
        v = regs_ptr[r]
        st.r[r] = V.P("M", v[1]) if isinstance(v, tuple) else v
    st.align["M"] = 4096
    c.run(st)
    return got["st"]


def evaluate(t, init_mem, st):
    """Concrete value of a model term, or None if the model claims none."""
    if isinstance(t, int):
        return t & MASK
    if isinstance(t, tuple):
        if t[0] == "P":
            b, off = t[1], t[2]
            base = 0
            while b in st.rel:
                par, up = st.rel[b]
                al = st.align.get(b, 1)
                a = evaluate(V.P(par, up), init_mem, st)
                base += (a & ~(al - 1)) - MEM
                b = par
                return (MEM + base + off) & MASK
            return (MEM + off) & MASK if b == "M" else None
        if t[0] == "ld" and t[1] == "M":
            return init_mem(t[2], t[3])
        if t[0] in ("lo32", "zx32"):
            v = evaluate(t[1], init_mem, st)
            return None if v is None else v & 0xFFFFFFFF
    return None


def written(st):
    cells = [(o, sz) for (b, o), (sz, _) in st.mem.items() if b == "M"]
    cells += [(o, sz) for b, o, sz in st.killed if b == "M"]
    return cells


def check_insn(fn, txt, rng):
    # Registers: half point into the sandbox (distinct, 8-aligned, room on
    # both sides), half hold random integers; memory is random.
    regs = {}
    for k, r in enumerate(GPR):
        if r == "rsp" or rng.random() < 0.6:
            regs[r] = ("ptr", PTR0 + 0x100 * k)
        else:
            regs[r] = rng.choice([0, 1, MASK, 1 << 63, 1 << 32, 0x7FFFFFFF, 0x10000, 0xFFFF, 0x800,
                                  rng.getrandbits(64)])
    mem0 = rng.randbytes(MEMSZ)
    ctypes.memmove(MEM, mem0, MEMSZ)

    def init_mem(off, n):
        return int.from_bytes(mem0[off:off + n], "little")

    try:
        st = model_step(txt, regs, init_mem)
    except V.Fail:
        return "model-rejects"  # fails closed: no claim to validate
    for k, r in enumerate(GPR):
        v = regs[r]
        wr(CTX + 8 * k, 8, MEM + v[1] if isinstance(v, tuple) else v)
    fn()
    after = ctypes.string_at(MEM, MEMSZ)
    for k, r in enumerate(GPR):
        cpu = rd(CTX + 0x100 + 8 * k, 8)
        before = MEM + regs[r][1] if isinstance(regs[r], tuple) else regs[r]
        m = st.r[r]
        unchanged = (m == (V.P("M", regs[r][1]) if isinstance(regs[r], tuple) else regs[r]))
        if unchanged and cpu != before:
            raise Diff(f"`{txt}`: CPU changed {r} ({before:#x} -> {cpu:#x}) but the model left it unchanged")
        ev = evaluate(m, init_mem, st)
        if ev is not None and ev != cpu:
            raise Diff(f"`{txt}`: {r} model {ev:#x} ({m!r}) != CPU {cpu:#x}")
    cover = written(st)
    diff = [] if mem0 == after else [i for i in range(MEMSZ) if mem0[i] != after[i]]
    for i in diff:
        if not any(o <= i < o + sz for o, sz in cover):
            raise Diff(f"`{txt}`: CPU wrote sandbox byte +{i:#x} the model did not write or havoc")
    for (b, o), (sz, val) in st.mem.items():
        if b != "M":
            continue
        ev = evaluate(val, init_mem, st)
        if ev is not None and ev & ((1 << (8 * sz)) - 1) != int.from_bytes(after[o:o + sz], "little"):
            raise Diff(f"`{txt}`: memory +{o:#x}/{sz} model {ev:#x} != CPU {int.from_bytes(after[o:o+sz], 'little'):#x}")
    return "ok"


def check_form_branch(fn, form, j, rng):
    regs = {}
    for k, r in enumerate(GPR):
        if r == "rsp" or rng.random() < 0.5:
            regs[r] = ("ptr", PTR0 + 0x100 * k)
        else:
            regs[r] = rng.choice([0, 1, 3, 1 << 32, 1 << 63, 0x800, 0x10000, 0xFFFF, MASK, rng.getrandbits(64)])
    mem0 = bytearray(rng.randbytes(MEMSZ))
    for o in range(0, MEMSZ, 8):  # some cells hold small values / pointers
        if rng.random() < 0.3:
            mem0[o:o + 8] = rng.choice([0, 3, 0x10000, MEM + o]).to_bytes(8, "little")
    mem0 = bytes(mem0)
    ctypes.memmove(MEM, mem0, MEMSZ)
    try:
        st = model_step(form, regs, lambda off, n: int.from_bytes(mem0[off:off + n], "little"))
        c = V.Checker("diff", [(0, "ret")], dict(post=lambda *x: None, exits={"ret"}, kbases=set(), call_seq=[]))
        m = c.decide(st, j)
    except (V.Fail, KeyError):
        return
    if m is None:
        return  # symbolic: the model forks both ways (sound)
    for k, r in enumerate(GPR):
        v = regs[r]
        wr(CTX + 8 * k, 8, MEM + v[1] if isinstance(v, tuple) else v)
    fn()
    cpu = rd(CTX + 0x300, 1) == 1
    if m != cpu:
        desc = ", ".join(f"{r}={MEM + v[1] if isinstance(v, tuple) else v:#x}" for r, v in regs.items())
        raise Diff(f"`{form}; {j}`: model {'taken' if m else 'not taken'} (flags {st.flags!r}), CPU {'taken' if cpu else 'not taken'} [{desc}]")


BRANCH_VALS = [0, 1, 2, 0x7FFFFFFFFFFFFFFF, 1 << 63, MASK, MASK - 1, 0x800, 0x801, 0x1000]


def branch_cases(jccs):
    cases = []
    for j in sorted(jccs):
        for kind in ("cmp", "test"):
            for a in BRANCH_VALS:
                for b in BRANCH_VALS:
                    if kind == "test" or True:
                        cases.append((j, kind, a, b))
    return cases


def branch_snip(j, kind):
    return [f"{kind} rax, rbx", f"{j} 1f", "xor ecx, ecx", "jmp 2f", "1:", "mov ecx, 1", "2:"]


def model_decide(j, kind, a, b):
    c = V.Checker("diff", [(0, "ret")], dict(post=lambda *x: None, exits={"ret"}, kbases=set(), call_seq=[]))
    st = V.St()
    st.flags = (kind, a, b)
    try:
        return c.decide(st, j)
    except KeyError:
        return "unmodelled"


def run(efi, pdb, selftest=False):
    fns = V.load_functions(efi, pdb)
    texts, jccs = set(), set()
    for name, insns in fns.items():
        for _a, t in insns:
            mn = t.split()[0]
            if mn.startswith("j") and mn != "jmp":
                jccs.add(mn)
            if not SKIP.search(t):
                texts.add(t.split("#")[0].strip())
    texts = sorted(texts)
    if selftest:
        return selftest_run(texts, jccs)
    return check(texts, jccs)


LIBS = {}


def check(texts, jccs, quiet=False):
    if not LIBS:
        fixed_map(CTX, 0x1000)
        fixed_map(MEM, MEMSZ)
        LIBS["i"] = build([[t] for t in texts])
        LIBS["b"] = build([branch_snip(j, k) for j, k, _a, _b in branch_cases(jccs)])
        fb = [(t, j) for t in texts if t.split()[0] in ("cmp", "test") for j in sorted(jccs)]
        flag = f"BYTE PTR ds:{CTX + 0x300:#x}"
        LIBS["fb"] = dict(zip(fb, build([[f"mov {flag}, 0", t, f"{j} 1f", "jmp 2f", "1:", f"mov {flag}, 1", "2:"]
                                         for t, j in fb])))
    fl, bl, cases = LIBS["i"], LIBS["b"], branch_cases(jccs)
    bad, n, rej = 0, 0, []
    rng = random.Random(0x5EED)
    for f, t in zip(fl, texts):
        ran = 0
        for _ in range(24):
            try:
                r = check_insn(f, t, rng)
            except Diff as e:
                if not quiet:
                    print(f"check-entry-semantics: FAIL {e}")
                bad += 1
                ran = -1
                break
            if r == "ok":
                ran += 1
        if quiet and bad:
            return bad  # mutant killed
        n += max(ran, 0)
        if ran == 0:
            rej.append(t)
    # Every cmp/test form the stubs use, from random states, then each jcc:
    # the model's flag term and `decide` must agree with the CPU branch.
    for (form, j), f in LIBS["fb"].items():
        for _ in range(48):
            try:
                check_form_branch(f, form, j, rng)
            except Diff as e:
                if not quiet:
                    print(f"check-entry-semantics: FAIL {e}")
                bad += 1
                break
            n += 1
        if quiet and bad:
            return bad
    nb = 0
    for f, (j, kind, a, b) in zip(bl, cases):
        wr(CTX + 0, 8, a)
        wr(CTX + 8, 8, b)
        for k in range(2, 16):
            if GPR[k] != "rsp":
                wr(CTX + 8 * k, 8, 0)
        wr(CTX + 8 * 7, 8, MEM + 0x3000)
        f()
        cpu = rd(CTX + 0x100 + 16, 8) == 1
        m = model_decide(j, kind, a, b)
        if m is None or m == "unmodelled":
            continue
        nb += 1
        if m != cpu and quiet:
            bad += 1
        elif m != cpu:
            print(f"check-entry-semantics: FAIL `{kind} {a:#x},{b:#x}; {j}`: model {'taken' if m else 'not taken'}, CPU {'taken' if cpu else 'not taken'}")
            bad += 1
    if quiet:
        return bad
    if rej:
        print("check-entry-semantics: never accepted by the model (no claim checked): " + "; ".join(rej))
    # Non-vacuity: only the iret-frame CS privilege test (modelled solely on
    # the hardware trap frame base TS, so a sandbox pointer is refused) may
    # go unchecked.
    for t in rej:
        if not re.fullmatch(r"test +BYTE PTR \[rsp\+0x[0-9a-f]+\],0x3", t):
            print(f"check-entry-semantics: FAIL `{t}` never ran differentially (vacuous)")
            bad += 1
    print(f"check-entry-semantics: {len(texts)} instruction forms, {n} differential runs, "
          f"{nb} branch cases ({', '.join(sorted(jccs))}), {len(rej)} rejected by the model (fail closed), {bad} mismatch(es)")
    return bad


# Mutants of the model's semantics (source patches to verify-entry-asm.py):
# each must make the differential check report a mismatch, so the check is
# not vacuous for the instruction forms the stubs use.
SEM_MUTANTS = [
    ("push moves rsp by 16", 'st.r["rsp"] = P(rsp[1], rsp[2] - 8)', 'st.r["rsp"] = P(rsp[1], rsp[2] - 16)'),
    ("push stores above rsp", 's.store(st, (rsp[1], rsp[2] - 8), 8, v, txt)', 's.store(st, (rsp[1], rsp[2]), 8, v, txt)'),
    ("pop leaves rsp", 'st.r["rsp"] = P(rsp[1], rsp[2] + 8)\n                    s.setreg(st, args[0], v)',
     'st.r["rsp"] = P(rsp[1], rsp[2])\n                    s.setreg(st, args[0], v)'),
    ("xchg does not store", 's.store(st, a, 8, st.r[r_], txt)', 'pass'),
    ("32-bit read keeps high half", 'return v & 0xFFFFFFFF if isinstance(v, int) else ("lo32", v)',
     'return v if isinstance(v, int) else ("lo32", v)'),
    ("sub rsp adds", 'st.r["rsp"] = P(rsp[1], rsp[2] - k)', 'st.r["rsp"] = P(rsp[1], rsp[2] + k)'),
    ("jb signed compare", 'lt = kind == "cmp" and a < b', 'lt = kind == "cmp" and (a ^ (1 << 63)) < (b ^ (1 << 63))'),
    ("test as cmp", 'z = (a & b if kind == "test" else a - b) & MASK == 0', 'z = (a - b) & MASK == 0'),
    ("store drops write", '        s.havoc(st, a[0], a[1], size)\n        st.mem[(a[0], a[1])] = (size, val)', '        pass'),
    ("lea ignores displacement", 's.setreg(st, args[0], a[1] if a[0] == "G" else P(a[0], a[1]))',
     's.setreg(st, args[0], a[1] if a[0] == "G" else P(a[0], 0))'),
    ("xor zeroes nothing", '                    s.setreg(st, args[0], 0)\n                    st.flags = None', '                    st.flags = None'),
]


def selftest_run(texts, jccs):
    global V
    base = check(texts, jccs)
    if base:
        return base
    keep, bad = V, 0
    orig = open(keep.__file__).read()
    for what, old, new in SEM_MUTANTS:
        if orig.count(old) != 1:
            print(f"  FAIL semantics mutant `{what}`: pattern matches {orig.count(old)} times")
            bad += 1
            continue
        m = type(sys)("vea_mut")
        m.__file__ = keep.__file__
        exec(compile(orig.replace(old, new), keep.__file__, "exec"), m.__dict__)
        V = m
        try:
            killed = check(texts, jccs, quiet=True) > 0
        finally:
            V = keep
        print(f"  {'OK  ' if killed else 'FAIL'} semantics mutant `{what}`: {'killed' if killed else 'SURVIVED'}")
        bad += not killed
    print(f"check-entry-semantics selftest: {len(SEM_MUTANTS)} semantics mutants, {bad} failure(s)")
    return bad


def main():
    av = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(av) != 2:
        raise SystemExit(__doc__)
    bad = run(av[0], av[1], selftest="--selftest" in sys.argv)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
