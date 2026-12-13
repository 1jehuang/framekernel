#!/usr/bin/env python3
"""Translation validation of the Ring 0/3 entry and exit machine code.

Disassembles the *built* UEFI kernel image (the bytes that boot, located via
the linker's PDB) and symbolically executes every path of each naked entry /
exit stub over a small, explicit x86-64 semantics (the only instructions these
stubs use; anything else fails closed). Each stub is checked against a
contract stated over symbolic register / stack / GS state:

  * swapgs pairing: GS-relative memory is touched only when the active GS.base
    is a kernel entry slot; every exit restores the GS pair the contract
    requires (syscall: user GS active + kernel slot parked; traps: the entry
    pair; paranoid NMI/#DF: decided from IA32_GS_BASE, axiom "exactly one of
    GS.base / KERNEL_GS_BASE is a kernel slot").
  * sysretq: 64-bit form; RCX/R11/RSP/GPRs are exactly the post-dispatch
    SyscallFrame / EntryCpu.user_rsp values (so the Kani-proved plan_sysret
    contract, RCX < USER_MAX and sanitized R11, is what reaches sysretq), and
    no kernel pointer survives in any register.
  * RFLAGS: syscall entry relies on IA32_FMASK (IF/TF/DF/AC/NT, read from the
    source constant); interrupt gates do not clear DF/AC, so every call into
    Rust must be preceded by `cld`, and by `clac` on SMAP paths.
  * Calls into Rust: 16-byte aligned RSP, DF=0, argument pointers as the
    callee signature requires; the callee is modelled by its SysV contract
    (callee-saved regs preserved, caller-saved and pointee memory havocked).
  * iretq frames: exact five-word frame location and contents; trampolines
    zero every GPR; context save / exit_to_kernel restore composes to "returns
    to the caller with callee-saved registers intact and eax = exit_code".
  * CR3 / KPTI: every CR3 write loads a published slot (kernel: TSS slot
    block [TS+0] / EntryCpu.kcr3 gs:[48]; user: [TS+8] / gs:[56] /
    EntryCpu.ucr3 [ec+56]); every call into Rust and every Ring 0 return runs
    on the kernel CR3, every Ring 3 return (iretq/sysretq) on the user CR3,
    paranoid (NMI/#DF) exits restore exactly the entry CR3, and under a user
    (or not yet known) CR3 only memory mapped in the shadow tables is touched
    (the trap stack top and EntryCpu in .kdata). A zero slot means KPTI off
    (shadow == kernel root), modelled as one shared fact. CR4 writes fail.
  * IF: interrupts are disabled for the whole user-CR3 window. Every CR3 write
    and every instruction executed under a user (or unknown) CR3 requires IF
    known clear: interrupt gates (IDT type 0x8E, checked in trap.rs) and
    IA32_FMASK clear it on entry; trampolines called from Rust start with IF
    unknown (an idle AP arrives from `sti; hlt` with IF=1) and must `cli`.
    `sti` fails closed. Axiom: Rust callees return with IF unchanged (kernel
    Rust runs with IF=0 apart from bracketed `sti; hlt; cli`).

The calls are matched in order to the `call {x}` / `x = sym path` operands in
the naked_asm! source. Direct targets must start at the unique expected native
procedure in the matching PDB. Mnemonic checks alone do not bind operands;
we still trust the symbol records, disassembler and callee contracts.

usage: scripts/verify-entry-asm.py [--build] [EFI [PDB]]
"""
import os, re, runpy, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target/x86_64-unknown-uefi/release")
GPR = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
       "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"]
R32 = {"eax": "rax", "ebx": "rbx", "ecx": "rcx", "edx": "rdx", "esi": "rsi",
       "edi": "rdi", "ebp": "rbp", "esp": "rsp"}
R32.update({f"r{i}d": f"r{i}" for i in range(8, 16)})
CALLEE_SAVED = {"rbx", "rbp", "r12", "r13", "r14", "r15", "rsp"}
MASK = (1 << 64) - 1


class Fail(Exception):
    pass


def src(path):
    return open(os.path.join(ROOT, path)).read()


SYSCALL_RS = src("crates/hal/src/syscall.rs")
TRAP_RS = src("crates/hal/src/trap.rs")
PRIV_RS = src("crates/hal/src/privilege.rs")


def struct_fields(text, name):
    m = re.search(r"struct %s \{(.*?)\n\s*\}" % name, text, re.S)
    return re.findall(r"(\w+): u64", m.group(1))


FRAME = struct_fields(SYSCALL_RS, "SyscallFrame")
IRET = struct_fields(SYSCALL_RS, "PreemptFrame")  # g is not u64: rip..ss
assert IRET == ["rip", "cs", "rflags", "rsp", "ss"], IRET
assert len(FRAME) == 15
MAX_CPUS = int(re.search(r"pub const MAX_CPUS: usize = (\d+);", src("crates/hal/src/tlb.rs")).group(1))
SLOT_BYTES = MAX_CPUS * int(re.search(r"size_of::<EntryCpu>\(\) == (\d+)\)", SYSCALL_RS).group(1))
fmask = re.search(r"pub const SYSCALL_FMASK: u64 = ([^;]*);", PRIV_RS).group(1)
for f in ["RFLAGS_IF", "RFLAGS_TF", "RFLAGS_DF", "RFLAGS_AC", "RFLAGS_NT"]:
    if f not in fmask:
        raise SystemExit(f"FAIL: SYSCALL_FMASK lacks {f}")
USER_CS, USER_DS, USER_RFLAGS = 0x23, 0x1B, 0x202


def macro_arm(text, mac, arm):
    """Asm lines of `macro_rules! mac` arm `(arm)`: `concat!` pieces joined,
    `$x:literal` metavariables substituted, nested macro calls expanded."""
    m = re.search(r"macro_rules! %s \{" % mac, text)
    if not m:
        raise Fail(f"macro {mac} not found")
    body = text[m.end():]
    arm = arm.strip()
    binds = {}
    if arm.startswith("@"):
        a = re.search(r"\(@ ([^)]*)\) => \{(.*?)\n        \};", body, re.S)
        names = re.findall(r"\$(\w+):literal", a.group(1)) if a else []
        vals = re.findall(r'"((?:[^"\\]|\\.)*)"', arm)
        binds = dict(zip(names, vals))
    else:
        a = re.search(r"\(%s\) => \{(.*?)\n        \};" % re.escape(arm), body, re.S)
    if not a:
        raise Fail(f"{mac}!({arm}) arm not found")
    code = a.group(a.lastindex)
    buf, out = "", []
    for tok in re.finditer(r'"((?:[^"\\]|\\.)*)"|\$(\w+)|(\w+)!\(((?:[^()"]|"(?:[^"\\]|\\.)*")*)\)', code):
        if tok.group(1) is not None:
            buf += tok.group(1)
        elif tok.group(2):
            buf += binds[tok.group(2)]
        elif tok.group(3) == "concat":
            sub = macro_arm_inline(text, tok.group(4), binds)
            buf += sub
        else:
            out += [x.strip() for x in buf.split("\\n") if x.strip()]
            buf = ""
            out += macro_arm(text, tok.group(3), tok.group(4))
    out += [x.strip() for x in buf.split("\\n") if x.strip()]
    return out


def macro_arm_inline(text, args, binds):
    """`concat!(...)` arguments joined into one string (nested macros as lines)."""
    buf = ""
    for tok in re.finditer(r'"((?:[^"\\]|\\.)*)"|\$(\w+)|(\w+)!\(((?:[^()"]|"(?:[^"\\]|\\.)*")*)\)', args):
        if tok.group(1) is not None:
            buf += tok.group(1)
        elif tok.group(2):
            buf += binds[tok.group(2)]
        else:
            buf += "\\n" + "\\n".join(macro_arm(text, tok.group(3), tok.group(4))) + "\\n"
    return buf


def expand_items(text, body, consts):
    """Asm strings of a naked_asm! body: string literals and macro calls in
    order, `{const}` substituted, `.if/.else/.endif` evaluated."""
    items = []
    for tok in re.finditer(r'"((?:[^"\\]|\\.)*)"|(\w+)!\(([\w ]*)\)', body):
        if tok.group(2) and tok.group(2) != "naked_asm":
            items += macro_arm(text, tok.group(2), tok.group(3))
        elif tok.group(1) is not None:
            items.append(tok.group(1))
    out, live = [], [True]
    for it in items:
        for k, v in consts.items():
            it = it.replace("{%s}" % k, str(v))
        if it.startswith(".if "):
            l, op, r = it[4:].split()
            live.append(live[-1] and ((int(l) == int(r)) == (op == "==")))
        elif it == ".else":
            c = live.pop()
            live.append(live[-1] and not c)
        elif it == ".endif":
            live.pop()
        elif live[-1]:
            out.append(it)
    return out


def naked_src(text, name):
    """(mnemonic list, {operand: sym target}) of a naked fn's asm."""
    m = re.search(r'unsafe extern "[\w]+" fn %s\(' % name, text)
    if not m:
        g = re.search(r"(\w+)!\(%s, ([^,]+), (\w+)\);" % name, text)
        if not g:
            raise Fail(f"naked fn {name} not found in source")
        mb = re.search(r"macro_rules! %s \{(.*?)\n    \}" % g.group(1), text, re.S).group(1)
        body = mb[mb.find("naked_asm!("):]
        body = body[: body.find("\n                );")]
        consts = {"vec": int(g.group(2), 0), "has_err": int(g.group(3) == "true")}
        syms = {k: v.split("::")[-1] for k, v in re.findall(r"(\w+) = sym ([\w:]+)", body)}
        ins = [i for i in expand_items(text, body, consts) if not re.match(r"^\d+:$", i)]
        return ins, syms
    body = text[m.start():]
    body = body[body.find("naked_asm!("):]
    first = body.split("\n", 1)[0]
    body = first if first.rstrip().endswith(");") else body[: body.find("\n        );")]
    if re.search(r"\w+!\(", body.replace("naked_asm!(", "")):
        consts = {k: int(v, 0) for k, v in re.findall(r"(\w+) = const (0x[0-9a-f]+|\d+)\b", body)}
        syms = {k: v.split("::")[-1] for k, v in re.findall(r"(\w+) = sym ([\w:]+)", body)}
        ins = [i for i in expand_items(text, body, consts) if not re.match(r"^\d+:$", i)]
        return ins, syms
    ins, syms = [], {}
    for l in body.splitlines():
        l = l.strip()
        m = re.match(r'(\w+) = sym ([\w:]+)', l)
        if m:
            syms[m.group(1)] = m.group(2).split("::")[-1]
        l = l.removeprefix("naked_asm!(")
        if l.startswith('"'):
            s = l[1: l.index('"', 1)]
            if not re.match(r"^\d+:$", s):
                ins.append(s)
    return ins, syms


# ---------------------------------------------------------------- binary ---
def decode_interval(dis, start, end):
    # Keep byte counts: skipping a bad decode or padding in the middle would
    # otherwise silently splice two distinct instruction streams together.
    cursor = start
    insns = []
    padding = False
    for line in dis.splitlines():
        mm = re.fullmatch(r'\s*([0-9a-f]+):\t([0-9a-f ]+)\t(.*)', line)
        if not mm:
            continue
        addr, raw, text = mm.groups()
        size = len(bytes.fromhex(raw))
        txt = text.strip()
        if (int(addr, 16) != cursor or not 1 <= size <= 15 or not txt
                or '(bad)' in txt or txt.startswith('.')):
            raise ValueError(f'invalid instruction at {cursor:#x}: {line}')
        if txt in ('int3', 'xchg   ax,ax') or re.match(r'(cs |data16 )*nop\b', txt):
            padding = True
        elif padding:
            raise ValueError(f'interior padding before {cursor:#x}')
        else:
            insns.append((cursor, txt))
        cursor += size
    if not insns or cursor != end:
        raise ValueError(f'incomplete entry range {start:#x}..{end:#x}')
    return insns


def decode_selftest():
    good = '10:\tfa\tcli\n11:\tc3\tret\n12:\tcc\tint3'
    if decode_interval(good, 16, 19) != [(16, 'cli'), (17, 'ret')]:
        raise ValueError('trailing padding control failed')
    for dis in (good.replace('11:', '10:'), good.replace('11:', '12:'),
                good.replace('fa\tcli', 'cc\tint3'), good.replace('ret', '(bad)'),
                good.replace('ret', '.byte 0xc3'), good.split('\n12:')[0]):
        try:
            decode_interval(dis, 16, 19)
        except ValueError:
            continue
        raise ValueError(f'invalid disassembly accepted: {dis}')
    print('verify-entry-asm: rejected 6 malformed instruction streams')


def load_functions(efi, pdb):
    runpy.run_path(os.path.join(ROOT, 'scripts/verify-efi-usercopy.py'))['require_matching_pdb'](efi, pdb)
    from pathlib import Path
    def reader(module):
        return runpy.run_path(os.path.join(ROOT, 'scripts', module + '.py'))['extract']

    spans = reader('linked_sections')(Path(efi))
    hdr = subprocess.check_output(['objdump', '-h', efi], text=True)
    secs = {int(i) + 1: (name, int(vma, 16)) for i, name, vma in
            re.findall(r"^\s*(\d+) (\S+)\s+[0-9a-f]+\s+([0-9a-f]+)", hdr, re.M)}
    code = {i: size for i, name, rva, size in spans}
    if (any(secs[i][0] != name for i, name, _, _ in spans) or
            len({secs[i][1] - rva for i, _, rva, _ in spans}) != 1):
        raise ValueError('inconsistent executable section layout')
    fns = []
    for i, offset, name in reader('linked_publics')(Path(pdb)):
        if i in code:
            if offset >= code[i]:
                raise ValueError(f'public outside executable section: {name}')
            fns.append((secs[i][1] + offset, name, secs[i][0]))
    entry_end = next(secs[i][1] + size for i, name, _, size in spans if name == '.kentry')
    extract = reader('linked_functions')
    PROCEDURES.clear()
    ENTRY_START.clear()
    for section, offset, length, name in extract(Path(pdb)):
        if section in code and secs[section][0] == '.text':
            if not 0 < length <= code[section] - offset:
                raise ValueError(f"procedure exceeds .text: {name}")
            PROCEDURES.setdefault(secs[section][1] + offset, []).append(name)
    out = {}
    for k, (va, n, sec) in enumerate(fns):
        m = re.search(r"(?:syscall|trap)6x86_64\d+(\w+)$", n)
        if not m:
            continue
        # KPTI: the user page tables map only .kentry, so only stubs placed
        # there are entry stubs; one left in .text is reported missing.
        if sec != ".kentry":
            continue
        end = next((v for v, _, label in fns[k+1:] if label == sec and v > va), entry_end)
        if not 0 < end - va <= 4096 or m.group(1) in out:
            raise ValueError(f'ambiguous or oversized entry: {n}')
        dis = subprocess.check_output(
            ['objdump', '-dwz', '-j', sec, '-M', 'intel', f'--start-address={va}',
             f'--stop-address={end}', efi], text=True)
        out[m.group(1)] = decode_interval(dis, va, end)
        ENTRY_START[m.group(1)] = va
    return out


# ---------------------------------------------------------- semantics -----
def P(base, off=0):
    return ("P", base, off)


def mentions(t, names):
    if isinstance(t, tuple):
        return any(mentions(x, names) for x in t)
    return isinstance(t, str) and t in names


class St:
    def __init__(s):
        s.r = {}
        s.mem = {}      # (base, off) -> (size, val)
        s.gsm = {}      # (gs term, off) -> val
        s.gs, s.kgs = None, None
        s.facts = {}    # condition key -> bool
        s.flags = None
        s.df0 = False   # DF known clear
        s.ac0 = False   # AC known clear (or SMAP off)
        s.rel = {}      # base -> (parent base, upper): base <= parent + upper
        s.align = {}    # base -> alignment
        s.swaps = 0
        s.killed = []   # (base, off, size) ranges overwritten by havoc
        s.log = []
        s.nfresh = 0
        s.cr3 = "K"          # "K" kernel, "U" user (shadow), "E" entry (unknown)
        s.cr3_entry = None   # resolved entry CR3 (paranoid exits restore it)
        s.ring3 = None       # ring of the last tested iret-frame CS
        s.if0 = False        # IF known clear

    def copy(s):
        n = St()
        n.__dict__.update({k: (dict(v) if isinstance(v, dict) else list(v) if isinstance(v, list) else v)
                           for k, v in s.__dict__.items()})
        return n

    def fresh(s, tag):
        s.nfresh += 1
        return ("F", tag, s.nfresh)


# Base symbols naming distinct memory objects: the kernel stack the stub runs
# on (K/KSTK/TS), the static EntryCpu slot (EC), and Rust-reference arguments
# (FX: &FxState, IMG: &PreemptFrame) which live in caller frames or statics
# above the callee's stack pointer, never in the area the stub carves below it.
SEPARATE = {"K", "KSTK", "TS", "EC", "FX", "IMG", "TRAPSTK", "R0"}


def root(st, b):
    while b in st.rel:
        b = st.rel[b][0]
    return b


def disjoint(st, a, b):
    (ba, oa, sa), (bb, ob, sb) = a, b
    if ba == bb:
        return oa + sa <= ob or ob + sb <= oa
    ra, rb = root(st, ba), root(st, bb)
    if ra != rb and ra in SEPARATE and rb in SEPARATE:
        return True  # distinct objects (precondition of the stub contract)
    for (x, ox, sx), (y, oy, sy) in ((a, b), (b, a)):
        # walk x up its relation chain to y
        u, cur = 0, x
        while cur in st.rel:
            par, up = st.rel[cur]
            u += up
            cur = par
            if cur == y and u + ox + sx <= oy:
                return True
    return False


def addr_of(st, op):
    """Parse an intel memory operand -> ('gs', off) | ('G', addr) | (base, off)."""
    m = re.search(r"gs:(0x[0-9a-f]+|\d+)", op)
    if m and "[" not in op:
        return ("gs", int(m.group(1), 0))
    m = re.search(r"\[([^\]]*)\]", op)
    if not m:
        raise Fail(f"bad mem operand {op}")
    e = m.group(1)
    if e.startswith("rip"):
        g = re.search(r"#\s*(0x[0-9a-f]+)", op) or re.search(r"#\s*(0x[0-9a-f]+)", RIP_COMMENT[0])
        if not g:
            raise Fail(f"rip-relative operand without resolved target: {op}")
        return ("G", int(g.group(1), 16))
    mm = re.fullmatch(r"(\w+)(?:([+-])(0x[0-9a-f]+|\d+))?", e)
    if not mm:
        raise Fail(f"unsupported addressing {op}")
    reg = R32.get(mm.group(1), mm.group(1))
    d = int(mm.group(3), 0) if mm.group(3) else 0
    if mm.group(2) == "-":
        d = -d
    v = st.r[reg]
    if not (isinstance(v, tuple) and v[0] == "P"):
        raise Fail(f"memory access through non-pointer {reg}={v!r} in `{op}`")
    return (v[1], v[2] + d)


RIP_COMMENT = [""]
PROCEDURES = {}
HANDLERS = {
    "handle_ipi": "hal::tlb::handle_ipi",
    "handle_resched_ipi": "hal::percpu::handle_resched_ipi",
    **{name: "hal::syscall::x86_64::" + name for name in
       ("dispatch_syscall", "preempt_user", "user_trap")},
    **{name: "hal::trap::x86_64::" + name for name in (
        "handle_breakpoint", "handle_page_fault", "db_lost_user_frame", "device_irq_handler",
        "handle_kernel_tick", "handle_lapic_timer", "handle_double_fault", "handle_cpu_exception",
        "handle_general_protection")},
}


def check_target(txt, callee):
    match = re.fullmatch(r"call\s+(0x[0-9a-f]+)", txt)
    need(match and callee in HANDLERS, f"unrecognized direct handler call: {txt} ({callee})")
    names = PROCEDURES.get(int(match[1], 16), [])
    need(names == [HANDLERS[callee]], f"{txt}: expected {HANDLERS[callee]}, found {names}")


ENTRY_START = {}  # decoded .kentry stub -> absolute start address


def size_of(op):
    for k, n in (("QWORD", 8), ("DWORD", 4), ("WORD", 2), ("BYTE", 1)):
        if k + " PTR" in op:
            return n
    return 8


# ---------------------------------------------------------------------------
# PRIVILEGED AXIOMS: the trusted base of this checker.
#
# Unprivileged instruction semantics (mov/push/pop/lea/xchg/cmp/test/jcc/...)
# are differentially tested against the host CPU by
# scripts/check-entry-semantics.py. The instructions below cannot run in user
# mode, so their effect is stated here, once, as the SDM describes it, and the
# symbolic executor calls only these functions for them. Reviewing this block
# (plus `xsave_rfbm`, the XSAVE family, owned by guppy) is reviewing the trust.
#
#   ax_trap_entry   interrupt/exception delivery on a TSS stack (SDM 6.14.2)
#   ax_swapgs       GS.base <-> IA32_KERNEL_GS_BASE (SDM SWAPGS)
#   ax_cr3_write    mov cr3, r64: the new root is the published slot it came
#                   from (bit 63 no-flush masked by btr is the same root)
#   ax_cr3_read     mov r64, cr3: reads the active root's value
#   ax_rdmsr        rdmsr IA32_GS_BASE only: EDX:EAX = active GS.base
#   ax_exit         iretq/sysretq end the path; the contract (`post`) checks
#                   the frame/registers they consume (SDM IRET, SYSRET)
#   ax_db_rsp0      isr_db only: the qword at TS+24 (IST1 slot block word 3)
#                   is this CPU's TSS.RSP0 value R0, a distinct TSS stack with
#                   the same premises as TS (16-aligned, frame page and slot
#                   block mapped in the KPTI shadow); while Ring 3 runs the
#                   CPU would push its frame at R0-40, so that area is free.
#                   Premise checked in the source by `ts_axiom_premises`.
# ---------------------------------------------------------------------------
KPTI_PLAN_RS = src("crates/hal/src/kpti_plan.rs")
KPTI_SLOT_BYTES = int(re.search(r"const KPTI_SLOT_BYTES: u64 = (\d+);", TRAP_RS).group(1))
ENTRY_FRAME_MAX = int(re.search(r"pub const ENTRY_FRAME_MAX: u64 = (\d+);", KPTI_PLAN_RS).group(1))
IA32_GS_BASE = 0xC0000101


def ts_axiom_premises():
    """Link the TS base to the Verus-proved TSS layout.

    Axiom (SDM 6.14.2): on delivery through a TSS stack the CPU sets
    RSP = (TSS.RSP0 or IST[n]) & ~0xF and pushes SS, RSP, RFLAGS, CS, RIP
    [, error code]. The stubs are checked with TS = that TSS value, frame at
    TS-40 (TS-48), CR3 pair at [TS], [TS+8]. That is exact only if the TSS
    value is 16-byte aligned and the slot block holds both qwords; the stubs'
    user-CR3 accesses stay inside the one page KPTI maps only if they are
    within [TS-ENTRY_FRAME_MAX, TS+KPTI_SLOT_BYTES) (Verus stack_top_page).
    Returns failures (empty when every premise holds in the source)."""
    bad = []
    m = re.search(r"verus_spec\(r =>(.*?)\)\)\]\s*pub fn tss_slot\(", KPTI_PLAN_RS, re.S)
    ens = re.sub(r"\s+", " ", m.group(1)) if m else ""
    for need_ in ("v & 0xf == 0", "slot >= 16",
                  "(v as int) + (slot as int) == (start as int) + (bytes as int)",
                  "(start as int) + (ENTRY_FRAME_MAX as int) <= (v as int)"):
        if need_ not in ens:
            bad.append(f"tss_slot ensures lacks `{need_}`")
    if "(top as int) + (slot as int) <= (p as int) + 4096" not in re.sub(r"\s+", " ", KPTI_PLAN_RS):
        bad.append("stack_top_page no longer proves the slot block is in the mapped page")
    # Every TSS stack write takes a value from the proved plan (`slots.N`,
    # which come only from tss_slot / ap_stack_slots).
    writes = re.findall(r"\.(rsp\[0\]|ist\[[^\]]*\])\s*=\s*([^;]*);", TRAP_RS)
    if len(writes) < 6:
        bad.append(f"expected >= 6 TSS stack writes in trap.rs, found {len(writes)}")
    for f, v in writes:
        if not re.fullmatch(r"slots\.[012]", v.strip()):
            bad.append(f"TSS {f} = {v.strip()} is not a proved slot")
    for n in re.findall(r"(?:tss_slot|ap_stack_slots)\([^;]*?,\s*(\w+),?\s*\)", TRAP_RS, re.S):
        if n != "KPTI_SLOT_BYTES":
            bad.append(f"TSS slot computed with slot size {n}, not KPTI_SLOT_BYTES")
    # ax_db_rsp0: IST1 slot word 3 holds exactly that CPU's RSP0 slot, written
    # next to every proved slot record, and #DB is gated on IST1.
    pub = re.search(r"fn publish_db_rsp0\(slots: \(u64, u64, u64\)\) \{(.*?)\n    \}", TRAP_RS, re.S)
    if not pub or "(slots.0 as *mut u64).add(3).write_volatile(slots.1)" not in pub.group(1):
        bad.append("publish_db_rsp0 does not store slots.1 (RSP0) into IST1 slot word 3")
    if TRAP_RS.count("record_slots(0, slots);\n            publish_db_rsp0(slots);") != 1 or \
            TRAP_RS.count("record_slots(index, slots);\n            publish_db_rsp0(slots);") != 1:
        bad.append("publish_db_rsp0 is not called with every proved slot record (BSP and AP)")
    if not re.search(r"IDT\.0\[1\] =\s*IdtEntry::interrupt_gate\(isr_db as \*const \(\) as usize, DOUBLE_FAULT_IST_INDEX\);", TRAP_RS):
        bad.append("#DB gate is not isr_db on IST1")
    if KPTI_SLOT_BYTES < 32:
        bad.append("IST1 slot block has no word 3 for the RSP0 value")
    if KPTI_SLOT_BYTES < 16 or KPTI_SLOT_BYTES % 16:
        bad.append(f"KPTI_SLOT_BYTES={KPTI_SLOT_BYTES} cannot hold the CR3 pair 16-aligned")
    return bad


def ts_span(st, b, off):
    """Offset range [lo, hi] from TS of `b + off` (`and rsp` re-alignment
    bases sit up to align-1 below their parent)."""
    lo = hi = off
    while b in st.rel:
        par, up = st.rel[b]
        lo += up - (st.align.get(b, 1) - 1)
        hi += up
        b = par
    return lo, hi


def ax_db_rsp0(st):
    st.align["R0"] = 16
    return P("R0", 0)


def ax_trap_entry(st, frame_off):
    """Hardware frame pushed below the proved TSS value TS (premises above)."""
    st.r["rsp"] = P("TS", frame_off)
    st.align = {"TS": 16}


def ax_swapgs(st):
    st.gs, st.kgs = st.kgs, st.gs
    st.swaps += 1


def ax_cr3_write(st, kind):
    """`kind` is the published slot the source value came from ('K'/'U')."""
    st.cr3 = kind
    st.cr3_writes = getattr(st, "cr3_writes", 0) + 1


def ax_cr3_read(st):
    return ("cr3val", st.cr3)


def ax_rdmsr(st):
    if st.r["rcx"] != IA32_GS_BASE:
        raise Fail(f"rdmsr of unexpected MSR {st.r['rcx']!r}")
    st.r["rax"] = ("msrlo", IA32_GS_BASE, st.gs)
    st.r["rdx"] = ("msrhi", IA32_GS_BASE, st.gs)


AX_EXIT = ("iretq", "sysretq")


PREEMPT_STUBS = {"isr_lapic_timer", "isr_resched"}
FAULT_VECTORS = {"isr_page_fault": 14, "isr_general_protection": 13,
                 **{"isr_exc_" + name: vector for name, vector in (
                     ("de", 0), ("db", 1), ("of", 4), ("br", 5), ("ud", 6), ("nm", 7),
                     ("ts", 10), ("np", 11), ("ss", 12), ("mf", 16), ("ac", 17),
                     ("mc", 18), ("xm", 19))}}
DISPATCH = {**dict.fromkeys(PREEMPT_STUBS, "preempt_user"),
            **dict.fromkeys(FAULT_VECTORS, "user_trap")}
ENTRY_CS = ("cs", ("ld", "TS", -32, 1, 0))


class Checker:
    def __init__(s, name, insns, spec):
        s.name, s.insns, s.spec = name, insns, spec
        s.idx = {a: i for i, (a, _) in enumerate(insns)}
        s.paths = 0
        s.origins = set()
        s.calls = spec.get("calls", [])
        s.src = ([], {})
        for t in (TRAP_RS, SYSCALL_RS):
            try:
                s.src = naked_src(t, name.split(" ")[0])
                break
            except Fail:
                pass

    def kernel_gs(s, st):
        g = st.gs
        return st.facts.get(("inslots", g)) is True

    def mapped_check(s, st, a, op):
        if st.cr3 == "K" or st.facts.get(("kpti_off",)) is True or a[0] == "gs":
            return
        if a[0] == "G" or root(st, a[0]) not in ("TS", "EC", "R0"):
            raise Fail(f"`{op}` touches {a[0]!r} under the {st.cr3} CR3 (not mapped in the KPTI shadow)")
        if root(st, a[0]) in ("TS", "R0"):
            lo, hi = ts_span(st, a[0], a[1])
            if lo < -ENTRY_FRAME_MAX or hi + 8 > KPTI_SLOT_BYTES:
                raise Fail(f"`{op}` at TS{lo:+#x}..{hi:+#x} under the {st.cr3} CR3 is outside the "
                           f"mapped entry-stack page [TS-{ENTRY_FRAME_MAX}, TS+{KPTI_SLOT_BYTES})")

    def slot_kind(s, v):
        """Which published CR3 a value is: 'K', 'U' or None."""
        if isinstance(v, tuple) and v[:2] == ("op", "btr") and v[3] == 63:
            v = v[2]
        if v in (("ld", "TS", 0, 8, 0), ("gsld", "KGS", 48), ("ld", "EC", 48, 8, 0)):
            return "K"
        if v in (("ld", "TS", 8, 8, 0), ("gsld", "KGS", 56), ("ld", "EC", 56, 8, 0)):
            return "U"
        return None

    def load(s, st, a, size, op):
        s.mapped_check(st, a, op)
        if a[0] == "gs":
            if not s.kernel_gs(st):
                raise Fail(f"GS-relative read `{op}` while GS.base={st.gs!r} is not a kernel slot")
            return st.gsm.get((st.gs, a[1]), ("gsld", st.gs, a[1]))
        if a[0] == "G":
            return ("glob", a[1])
        k = (a[0], a[1])
        if s.spec.get("rsp0_slot") and k == ("TS", 24) and size == 8 and k not in st.mem:
            return ax_db_rsp0(st)
        if k in st.mem and st.mem[k][0] == size:
            return st.mem[k][1]
        if k in st.mem or any(not disjoint(st, (a[0], a[1], size), r) for r in st.killed):
            return st.fresh("havocked")
        return ("ld", a[0], a[1], size, 0)

    def store(s, st, a, size, val, op):
        s.mapped_check(st, a, op)
        if a[0] == "gs":
            if not s.kernel_gs(st):
                raise Fail(f"GS-relative write `{op}` with non-kernel GS {st.gs!r}")
            st.gsm[(st.gs, a[1])] = val
            return
        if a[0] == "G":
            return  # statics (NMI_LAST_RSP): outside the modelled frame state
        if a[0] not in s.spec["kbases"] and a[0] not in st.rel:
            raise Fail(f"store through non-kernel base {a[0]!r} `{op}`")
        s.havoc(st, a[0], a[1], size)
        st.mem[(a[0], a[1])] = (size, val)

    def havoc(s, st, base, off, size):
        st.killed.append((base, off, size))
        for k in list(st.mem):
            if not disjoint(st, (base, off, size), (k[0], k[1], st.mem[k][0])):
                del st.mem[k]

    def val(s, st, op):
        op = op.strip()
        if op in st.r:
            return st.r[op]
        if op in R32:
            v = st.r[R32[op]]
            # A 32-bit register operand is the low half (found by
            # check-entry-semantics.py: `test eax,eax` on rax = 1<<32 is zero).
            return v & 0xFFFFFFFF if isinstance(v, int) else ("lo32", v)
        if re.fullmatch(r"-?0x[0-9a-f]+|-?\d+", op):
            return int(op, 0) & MASK
        if "PTR" in op or "[" in op or "gs:" in op:
            return s.load(st, addr_of(st, op), size_of(op), op)
        raise Fail(f"operand {op}")

    def setreg(s, st, op, v):
        if op in R32:
            op = R32[op]
            v = v & 0xFFFFFFFF if isinstance(v, int) else ("zx32", v)
        if op not in GPR:
            raise Fail(f"bad dest {op}")
        st.r[op] = v

    def run(s, st):
        work = [(0, st)]
        while work:
            pc, st = work.pop()
            steps = 0
            while True:
                steps += 1
                if steps > 400 or pc >= len(s.insns):
                    raise Fail(f"path ran off the function at index {pc}")
                addr, txt = s.insns[pc]
                parts = txt.split(None, 1)
                mn, ops = parts[0], (parts[1] if len(parts) > 1 else "")
                ops_nc = ops.split("#")[0].strip()
                RIP_COMMENT[0] = ops
                args = [x.strip() for x in re.split(r",(?![^\[]*\])", ops_nc)] if ops_nc else []
                st.log.append(txt)
                nxt = pc + 1
                if "cr4" in txt or ("cr" in ops_nc and "cr3" not in ops_nc and mn == "mov"
                                    and re.search(r"\bcr\d", ops_nc)):
                    raise Fail(f"control-register access in entry stub: {txt}")
                if st.cr3 != "K" and not st.if0 and st.facts.get(("kpti_off",)) is not True:
                    raise Fail(f"`{txt}` under the {st.cr3} CR3 with IF possibly set")
                if mn == "mov" and args and args[0] == "cr3":
                    if not st.if0:
                        raise Fail("CR3 written with IF possibly set (user-CR3 window must be cli)")
                    k = s.slot_kind(st.r.get(args[1]))
                    if k is None:
                        raise Fail(f"CR3 loaded from {st.r.get(args[1])!r}, not a published KPTI slot")
                    if st.cr3 == "E":
                        raise Fail("CR3 written before the entry CR3 is known")
                    ax_cr3_write(st, k)
                    pc = nxt
                    continue
                if mn == "mov" and len(args) == 2 and args[1] == "cr3":
                    s.setreg(st, args[0], ax_cr3_read(st))
                    pc = nxt
                    continue
                if mn == "rep" and ops.startswith("movs QWORD"):
                    n = st.r["rcx"]
                    if not isinstance(n, int) or not st.df0:
                        raise Fail(f"rep movsq with rcx={n!r} df0={st.df0}")
                    for i in range(n):
                        d, sr = st.r["rdi"], st.r["rsi"]
                        v = s.load(st, (sr[1], sr[2]), 8, txt)
                        s.store(st, (d[1], d[2]), 8, v, txt)
                        st.r["rdi"], st.r["rsi"] = P(d[1], d[2] + 8), P(sr[1], sr[2] + 8)
                    st.r["rcx"] = 0
                    pc = nxt
                    continue
                if mn == "swapgs":
                    ax_swapgs(st)
                elif mn == "push":
                    v = s.val(st, args[0])
                    rsp = st.r["rsp"]
                    st.r["rsp"] = P(rsp[1], rsp[2] - 8)
                    s.store(st, (rsp[1], rsp[2] - 8), 8, v, txt)
                elif mn == "pop":
                    rsp = st.r["rsp"]
                    v = s.load(st, (rsp[1], rsp[2]), 8, txt)
                    st.r["rsp"] = P(rsp[1], rsp[2] + 8)
                    s.setreg(st, args[0], v)
                elif mn == "mov":
                    v = s.val(st, args[1])
                    if args[0] in st.r or args[0] in R32:
                        s.setreg(st, args[0], v)
                    else:
                        s.store(st, addr_of(st, args[0]), size_of(args[0]), v, txt)
                elif mn == "xchg":
                    r_, m_ = (args[0], args[1]) if args[0] in st.r else (args[1], args[0])
                    a = addr_of(st, m_)
                    old = s.load(st, a, 8, txt)
                    s.store(st, a, 8, st.r[r_], txt)
                    st.r[r_] = old
                elif mn == "lea":
                    a = addr_of(st, args[1])
                    s.setreg(st, args[0], a[1] if a[0] == "G" else P(a[0], a[1]))
                elif mn == "xor" and args[0] == args[1]:
                    s.setreg(st, args[0], 0)
                    st.flags = None
                elif mn in ("and", "sub", "add") and args[0] == "rsp":
                    st.flags = None
                    rsp, k = st.r["rsp"], int(args[1], 0)
                    if mn == "sub":
                        st.r["rsp"] = P(rsp[1], rsp[2] - k)
                    elif mn == "add":
                        st.r["rsp"] = P(rsp[1], rsp[2] + k)
                    else:
                        al = (-k) & MASK if k >> 63 else None
                        k2 = k - (1 << 64)
                        if not (al and k2 == -al):
                            raise Fail("unsupported and on rsp")
                        if st.align.get(rsp[1], 1) >= al and rsp[2] % al == 0:
                            pass
                        else:
                            nb = f"A{al}_{len(st.rel)}"
                            st.rel[nb] = (rsp[1], rsp[2])
                            st.align[nb] = al
                            st.r["rsp"] = P(nb, 0)
                elif mn in ("shl", "or", "sub", "add", "and", "btr"):
                    a, b = s.val(st, args[0]), s.val(st, args[1])
                    if mn == "btr" and isinstance(a, int) and isinstance(b, int):
                        r = a & ~(1 << b)
                    elif mn == "shl" and isinstance(a, tuple) and a[0] == "msrhi" and b == 32:
                        r = ("msrhi<<32",) + a[1:]
                    elif mn == "or" and isinstance(a, tuple) and isinstance(b, tuple) and a[0] == "msrlo" and b[0] == "msrhi<<32" and a[1:] == b[1:]:
                        r = ("msr",) + a[1:]
                    elif mn == "sub" and isinstance(a, tuple) and a[0] == "msr" and isinstance(b, int):
                        r = ("gsoff", a[2], b)
                    else:
                        r = ("op", mn, a, b)
                    s.setreg(st, args[0], r)
                    st.flags = None  # result flags are not modelled
                elif mn == "rdmsr":
                    ax_rdmsr(st)
                elif mn == "test" and args[1] == "0x3" and args[0].startswith("BYTE PTR [rsp+"):
                    # iret-frame CS privilege test: frame CS is at the hardware
                    # frame (TS-32) on entry, or wherever RSP+8 is on exit.
                    a = addr_of(st, args[0])
                    if a[0] != "TS":
                        raise Fail(f"CS test `{txt}` not on the trap frame")
                    st.flags = ("cs", s.val(st, args[0]), 3)
                elif mn in ("cmp", "test"):
                    a, b = s.val(st, args[0]), s.val(st, args[1])
                    if (isinstance(a, tuple) and a[0] == "lo32" and isinstance(a[1], tuple)
                            and a[1][0] == "cr3val" and b == 0x800):
                        a = a[1]  # `test eax, 0x800`: bit 11 is in the low half
                    st.flags = (mn, a, b)
                elif mn.startswith("j"):
                    tgt = int(args[0], 16)
                    if mn != "jmp" and tgt not in s.idx and s.decide(st, mn) is False:
                        # Never taken under the CR3 axiom: the bit-11 escape
                        # to rk_kpti_ring0_fatal (Ring 0 under a user root).
                        pc = nxt
                        continue
                    if mn == "jmp" and tgt not in s.idx and s.spec.get("tail"):
                        need(tgt == ENTRY_START.get(s.spec['tail']),
                             f"tail jump to {tgt:#x}, not {s.spec['tail']}")
                        s.end(st, "tailjmp")
                        break
                    if tgt not in s.idx:
                        raise Fail(f"jump to {tgt:#x} outside the stub")
                    if mn == "jmp":
                        nxt = s.idx[tgt]
                    else:
                        taken = s.decide(st, mn)
                        if taken is None:
                            alt = st.copy()
                            s.assume(alt, mn, True)
                            work.append((s.idx[tgt], alt))
                            s.assume(st, mn, False)
                        elif taken:
                            nxt = s.idx[tgt]
                elif mn == "cld":
                    st.df0 = True
                elif mn == "clac":
                    st.ac0 = True
                elif mn == "cli":
                    st.if0 = True
                elif mn in ("fxsave64", "xsave64", "xsavec64"):
                    a = addr_of(st, args[0])
                    if mn != "fxsave64":
                        s.xsave_rfbm(st, mn)
                    if mn == "xsave64":
                        # Standard-format XSAVE never writes header bytes 8..63;
                        # XRSTOR #GPs on a stray bit, so they must be zeroed first.
                        for off in range(512, 576, 8):
                            v = st.mem.get((a[0], a[1] + off))
                            if v != (8, 0):
                                raise Fail(f"xsave64 header qword +{off:#x} not zeroed before save: {v!r}")
                    st.fp_saved = True
                    # FXSAVE: 512 bytes. XSAVE/XSAVEC with XCR0_MANAGED (x87|SSE|AVX):
                    # at most legacy 512 + header 64 + AVX 256 = 832 bytes.
                    s.havoc(st, a[0], a[1], 512 if mn == "fxsave64" else 832)
                    if a[0] not in s.spec["kbases"] and a[0] not in st.rel:
                        raise Fail("FP save to non-kernel base")
                    if st.align.get(a[0], 1) < (16 if mn == "fxsave64" else 64) or a[1] % 16:
                        raise Fail(f"{mn} area {a!r} not aligned")
                    if mn == "fxsave64":
                        st.fxarea, st.fxreset = a, False
                elif mn in ("fxrstor64", "xrstor64"):
                    a = addr_of(st, args[0])
                    if mn == "xrstor64":
                        s.xsave_rfbm(st, mn)
                    if s.spec.get("save_before_load") and a[0] != "G" and not getattr(st, "fp_saved", False):
                        raise Fail(f"{mn} from {a!r} before the live FP state was saved (clobbers it)")
                    if mn == "fxrstor64" and a[0] == "G":
                        st.fxreset = True
                    elif mn == "fxrstor64" and s.spec.get("fx_contract") and getattr(st, "fxarea", None) is not None:
                        if getattr(st, "fxarea", None) != a:
                            raise Fail(f"fxrstor64 from {a!r}, not this stub's FXSAVE area")
                        st.fxrestored = True
                elif mn == "lock" and ops.startswith("inc"):
                    a = addr_of(st, ops.split(None, 1)[1])
                    st.flags = None
                    if a[0] != "G":
                        raise Fail("lock inc on non-global")
                elif mn == "call":
                    st.pc = pc
                    st.flags = None  # SysV: callees clobber RFLAGS status bits
                    last = nxt >= len(s.insns) or s.insns[nxt][1].startswith("ud2")
                    s.do_call(st, last)
                    if last:
                        s.end(st, "noreturn-call")
                        break
                elif mn == "ud2":
                    raise Fail("ud2 reached (a noreturn call returned?)")
                elif mn in AX_EXIT + ("ret",):
                    s.end(st, mn)
                    break
                else:
                    raise Fail(f"instruction outside the modelled subset: {txt}")
                pc = nxt
        if s.name in DISPATCH or s.name == "isr_db":
            need(s.origins == {True, False}, "missing kernel or user dispatch path")
        return s.paths

    def xsave_rfbm(s, st, mn):
        """XSAVE*/XRSTOR requested-feature bitmap EDX:EAX must be exactly
        XCR0_MANAGED (x87|SSE|AVX): fewer bits leave user state live across
        tasks, more bits overflow the 832-byte area bound."""
        eax, edx = s.val(st, "eax"), s.val(st, "edx")
        if not (isinstance(eax, int) and isinstance(edx, int)) or (eax & 0xFFFFFFFF, edx & 0xFFFFFFFF) != (0b111, 0):
            raise Fail(f"{mn} RFBM edx:eax = {edx!r}:{eax!r}, not XCR0_MANAGED 0:0x7")

    def decide(s, st, mn):
        if st.flags is None:
            raise Fail(f"`{mn}` on flags the model does not track (written by arithmetic/call or never set)")
        kind, a, b = st.flags
        if isinstance(a, int) and isinstance(b, int):
            z = (a & b if kind == "test" else a - b) & MASK == 0
            lt = kind == "cmp" and a < b
            return {"je": z, "jne": not z, "jb": lt, "jae": not lt, "jz": z, "jnz": not z}[mn]
        if (kind == "test" and isinstance(a, tuple) and a[0] == "cr3val"
                and b == 0x800 and a[1] in ("K", "U")):
            # KPTI_USER_PCID_BIT tags exactly the published user CR3
            z = a[1] == "K"
            return {"je": z, "jne": not z, "jz": z, "jnz": not z}[mn]
        k = s.key(st)
        if k == ENTRY_CS:
            need(mn in ("je", "jne", "jz", "jnz"), "saved CS requires a zero-flag branch")
        if k in st.facts:
            v = st.facts[k]
            return {"je": v, "jne": not v, "jb": v, "jae": not v, "jz": v, "jnz": not v}[mn]
        return None

    def key(s, st):
        kind, a, b = st.flags
        if kind == "cmp" and isinstance(a, tuple) and a[0] == "gsoff" and b == SLOT_BYTES:
            if a[2] not in s.spec.get("slots", ()):
                raise Fail(f"GS slot range base {a[2]:#x} is not ENTRY_CPU")
            return ("inslots", a[1])
        # KPTI reads a byte, then the timer/reschedule dispatcher tests a
        # qword. Both tests mask the same two bits of the original saved CS.
        # Do not identify rewritten, havocked or displaced frame words.
        if kind == "test" and a == ("ld", "TS", -32, 8, 0) and b == 3:
            return ENTRY_CS
        if kind == "cs":
            return ("cs", a)
        if kind == "test" and a == b and s.slot_kind(a):
            return ("kpti_off",)
        if kind == "test" and isinstance(a, tuple) and a[0] == "cr3val" and b == 0x800:
            return ("cr3_untagged", a[1])
        if kind == "cmp" and isinstance(a, tuple) and a[0] == "cr3val" and s.slot_kind(b) == "U":
            return ("cr3_is_user", a[1])
        return (kind, a, b)

    def assume(s, st, mn, taken):
        k = s.key(st)
        v = taken if mn in ("je", "jb", "jz") else not taken
        st.facts[k] = v
        if k[0] == "inslots" and s.spec.get("paranoid"):
            # axiom: exactly one of GS.base / KERNEL_GS_BASE is a kernel slot
            other = st.kgs if k[1] == st.gs else st.gs
            st.facts[("inslots", other)] = not v
        if k[0] == "test" and k[1] == k[2] and mentions(k[1], {"user_trap"}):
            st.uret_zero = v
        if k[0] == "cmp" and k[2] == 0 and k[1] == ("glob", s.spec.get("smap")):
            st.smap_off = v
        if k[0] == "cs":
            # `test byte [frame.cs], 3`: zero = Ring 0 interrupted/resumed
            st.ring3 = not v
            if st.cr3 == "E" and not s.spec.get("cs_keeps_cr3"):
                st.cr3 = "U" if st.ring3 else "K"
                st.cr3_entry = st.cr3
        if k[0] == "cr3_untagged":
            st.facts[("cr3_is_user", k[1])] = not v
            if st.cr3 == "E":
                st.cr3 = "K" if v else "U"
                st.cr3_entry = st.cr3
        if k[0] == "cr3_is_user":
            if st.cr3 == "E":
                # axiom: CR3 is always this CPU's published kernel or user CR3
                st.cr3 = "U" if v else "K"
                st.cr3_entry = st.cr3

    def do_call(s, st, last):
        # Binary and source mnemonics are compared 1:1 (compare_source), so
        # the callee is the `sym` operand of the source item at this index.
        # (k-th `call` in the binary <-> k-th `call {sym}` in the source.)
        srcins, syms = s.src
        k = sum(1 for _, t in s.insns[: st.pc] if t.startswith("call"))
        scalls = [re.match(r"call \{(\w+)\}", i) for i in srcins if i.startswith("call")]
        if k >= len(scalls) or not scalls[k] or scalls[k].group(1) not in syms:
            raise Fail(f"binary call #{k} has no matching `call {{sym}}` in the source")
        callee = syms[scalls[k].group(1)]
        check_target(s.insns[st.pc][1], callee)
        if callee not in s.spec["call_seq"]:
            raise Fail(f"callee {callee} lacks a contract")
        rsp = st.r["rsp"]
        if st.align.get(rsp[1], 1) < 16 or rsp[2] % 16 != 0:
            raise Fail(f"call {callee}: RSP {rsp!r} not 16-byte aligned")
        if not st.df0:
            raise Fail(f"call {callee}: DF not cleared (interrupt gates keep user DF)")
        if st.cr3 != "K" and st.facts.get(("kpti_off",)) is not True:
            raise Fail(f"call {callee}: Rust entered on the {st.cr3} CR3 (KPTI kernel CR3 not loaded)")
        if s.spec.get("smap") and not st.ac0 and not getattr(st, "smap_off", False):
            raise Fail(f"call {callee}: SMAP on but AC not cleared")
        if callee in ("preempt_user", "user_trap"):
            need(DISPATCH.get(s.name) == callee, f"unexpected {callee} in {s.name}")
            st.dispatch_calls = getattr(st, "dispatch_calls", 0) + 1
        c = CONTRACTS[callee]
        c.get("pre", lambda st: None)(st)
        # callee frame below rsp
        s.havoc(st, rsp[1], rsp[2] - (1 << 40), 1 << 40)
        for reg, size in c.get("mut", ()):
            p = st.r[reg]
            s.havoc(st, p[1], p[2], size)
            for o in range(0, size, 8):
                st.mem[(p[1], p[2] + o)] = (8, ("post", callee, p[1], p[2] + o))
        for o in c.get("gs_mut", ()):
            st.gsm[(st.gs, o)] = ("post", callee, "gs", o)
        if c.get("kgs_mut"):
            st.kgs = ("post", callee, "KERNEL_GS_BASE")
        if c.get("gs_mut_active"):
            st.gs = ("post", callee, "GS_BASE")
        for r in GPR:
            if r not in CALLEE_SAVED:
                st.r[r] = ("clobber", callee, r)
        st.r["rax"] = ("ret", callee)

    def end(s, st, how):
        s.paths += 1
        if s.name in DISPATCH:
            kernel = st.facts.get(ENTRY_CS)
            need(kernel is not None, "missing original saved CS")
            need(getattr(st, "dispatch_calls", 0) == int(not kernel),
                 f"{DISPATCH[s.name]} must run exactly once for user entry and never for kernel entry")
            s.origins.add(kernel)
        if s.name == "isr_db":
            kernel = st.facts.get(ENTRY_CS)
            need(kernel is not None and (how == "tailjmp") == (not kernel),
                 "#DB continuation must be taken exactly for user origin")
            s.origins.add(kernel)
        if how not in s.spec["exits"]:
            raise Fail(f"unexpected exit {how}")
        if st.facts.get(("kpti_off",)) is not True and how != "noreturn-call":
            want = s.spec["cr3_exit"](st, how)
            if st.cr3 != want:
                raise Fail(f"{how} on the {st.cr3} CR3, KPTI requires {want}")
        s.spec["post"](st, how)


def need(cond, msg):
    if not cond:
        raise Fail(msg)


def kernelish(t, kernel_names):
    """A kernel pointer, kernel GS value, raw callee clobber or kernel-held load."""
    if not isinstance(t, tuple):
        return t in kernel_names
    if t[0] == "P" or t[0] in ("clobber", "gsld", "F"):
        return True
    if t[0] == "post":
        return False  # a value the Rust callee stored in the user frame image
    return any(kernelish(x, kernel_names) for x in t[1:])


def leak_free(st, regs, kernel_names):
    for r in regs:
        need(not kernelish(st.r[r], kernel_names), f"{r}={st.r[r]!r} leaks a kernel value to Ring 3")


# ---------------------------------------------------------------- specs ---
def frame_pre(base_off, src_regs):
    def pre(st):
        p = st.r["rdi"]
        need(p == P(*base_off), f"frame pointer rdi={p!r}")
        for i, f in enumerate(FRAME):
            v = st.mem.get((p[1], p[2] + 8 * i), (0, None))[1]
            need(v == src_regs[f], f"SyscallFrame.{f} slot holds {v!r}, want {src_regs[f]!r}")
    return pre


CONTRACTS = {}


def syscall_spec():
    user = {r: f"u_{r}" for r in GPR}
    user["rcx"], user["r11"], user["rsp"] = "u_rip", "u_rflags", "u_rsp"

    def init():
        st = St()
        st.r = dict(user)
        st.gs, st.kgs = "UGS", "KGS"
        st.facts = {("inslots", "KGS"): True, ("inslots", "UGS"): False}
        st.gsm = {("KGS", 0): P("KSTK", 0)}
        st.align = {"KSTK": 16}
        st.df0 = st.ac0 = True  # IA32_FMASK clears IF/TF/DF/AC/NT
        st.if0 = True
        st.cr3 = "U"
        return st

    def pre(st):
        frame_pre(("KSTK", -120), user)(st)
        need(st.gsm.get(("KGS", 8)) == "u_rsp", "EntryCpu.user_rsp != user RSP at dispatch")
        need(st.gs == "KGS" and st.kgs == "UGS", "dispatch must run with kernel GS active, user GS parked")

    CONTRACTS["dispatch_syscall"] = dict(pre=pre, mut=[("rdi", 120)], gs_mut=[8, 24], kgs_mut=True)

    def post(st, how):
        need(how == "sysretq", "syscall exit is sysretq")
        post = lambda f: ("post", "dispatch_syscall", "KSTK", -120 + 8 * FRAME.index(f))
        need(st.r["rcx"] == post("rcx"), f"sysret RIP(RCX)={st.r['rcx']!r} is not plan_sysret's frame.rcx")
        need(st.r["r11"] == post("r11"), f"sysret RFLAGS(R11)={st.r['r11']!r} is not plan_sysret's frame.r11")
        need(st.r["rsp"] == ("post", "dispatch_syscall", "gs", 8), f"sysret RSP={st.r['rsp']!r}")
        need(st.r["rax"] == ("ret", "dispatch_syscall"), "rax is not the return value")
        for f in FRAME:
            if f not in ("rax",):
                need(st.r[f] == post(f), f"{f} not restored from frame")
        need(st.kgs == "KGS" and st.gs == ("post", "dispatch_syscall", "KERNEL_GS_BASE"),
             f"GS pair at sysret ({st.gs!r},{st.kgs!r}) is not (user, kernel slot)")
        need(st.swaps == 2, "swapgs count != 2")
        leak_free(st, GPR, {"KSTK", "KGS"})

    return dict(init=init, post=post, exits={"sysretq"}, kbases={"KSTK"},
                call_seq=["dispatch_syscall"], cr3_exit=lambda st, how: "U")


def iret_resume_spec():
    def init():
        st = St()
        st.r = {r: f"k_{r}" for r in GPR}
        st.r["rdi"] = P("IMG", 0)
        st.r["rsi"] = P("EC", 0)
        st.gs, st.kgs = "G0", "K0"
        return st

    def post(st, how):
        for i, f in enumerate(FRAME):
            need(st.r[f] == ("ld", "IMG", 8 * i, 8, 0), f"{f} not loaded from img.g.{f}")
        exit_frame_post(st)
        need((st.gs, st.kgs) == ("G0", "K0") and st.swaps == 0, "GS changed")

    return dict(init=init, post=post, exits={"iretq"}, kbases={"EC"}, call_seq=[],
                cr3_exit=lambda st, how: "U")


EXIT_OFF = 64  # EntryCpu::exit (ENTRY_CPU_EXIT): KPTI-mapped copy of the image


def exit_frame_post(st):
    """`iretq` frame is the `.kdata` copy of img.rip..img.ss in EntryCpu.exit."""
    need(st.r["rsp"] == P("EC", EXIT_OFF + 120), f"iretq RSP={st.r['rsp']!r} is not EntryCpu.exit's frame")
    for i in range(5):
        v = st.mem.get(("EC", EXIT_OFF + 120 + 8 * i), (0, None))[1]
        need(v == ("ld", "IMG", 120 + 8 * i, 8, 0), f"exit frame word {i}={v!r} is not img's")


def trampoline_spec(name):
    resume = name == "resume_user_trampoline"
    ks = ["rbp", "rbx", "r12", "r13", "r14", "r15"]

    def init():
        st = St()
        st.r = {r: f"k_{r}" for r in GPR}
        st.r.update(rsp=P("K", 0), rdi=P("IMG", 0) if resume else "entry_rip",
                    rsi="user_rsp", rdx=P("FX", 0), rcx=P("EC", 0))
        st.gs, st.kgs = "G0", "K0"
        return st

    def post(st, how):
        # context save: return_rsp -> A, [A+0x400] -> K-48, K-48.. = callee-saved
        rr = st.mem.get(("EC", 16), (0, None))[1]
        need(isinstance(rr, tuple) and rr[0] == "P" and st.align.get(rr[1]) == 64 and rr[2] == 0,
             f"EntryCpu.return_rsp={rr!r} is not the 64-aligned FP area")
        need(st.mem.get((rr[1], 0x400), (0, None))[1] == P("K", -48), "saved pre-alignment RSP")
        for i, r in enumerate(ks):
            need(st.mem.get(("K", -8 * (i + 1)), (0, None))[1] == f"k_{r}", f"saved {r}")
        if resume:
            for i, f in enumerate(FRAME):
                need(st.r[f] == ("ld", "IMG", 8 * i, 8, 0), f"{f} not from img")
            exit_frame_post(st)
        else:
            rsp = st.r["rsp"]
            need(rsp == P("EC", EXIT_OFF + 120), f"iretq RSP={rsp!r} is not EntryCpu.exit's frame")
            fr = [st.mem.get((rsp[1], rsp[2] + 8 * i), (0, None))[1] for i in range(5)]
            need(fr == ["entry_rip", USER_CS, USER_RFLAGS, "user_rsp", USER_DS],
                 f"iretq frame {fr!r}")
            for r in GPR:
                if r != "rsp":
                    need(st.r[r] == 0, f"{r} not zeroed before iretq")
        need((st.gs, st.kgs) == ("G0", "K0") and st.swaps == 0, "GS changed")
        # compose with exit_to_kernel from this saved state
        CHAIN.append((name, st))

    return dict(init=init, post=post, exits={"iretq"}, kbases={"K", "EC"}, call_seq=[],
                cr3_exit=lambda st, how: "U", save_before_load=not resume)


CHAIN = []


def exit_to_kernel_check(fns, saved_name, saved):
    def init():
        st = St()
        st.r = {r: f"x_{r}" for r in GPR}
        st.r["rdi"] = P("EC", 0)
        st.r["rsp"] = P("TRAPSTK", 0)
        st.mem = {k: v for k, v in saved.mem.items() if k[0] in ("EC", "K") or k[0] in saved.rel}
        st.mem.pop(("EC", 24), None)  # exit_code: written by the exit path
        st.rel, st.align = dict(saved.rel), dict(saved.align)
        st.gs, st.kgs = "G0", "K0"
        return st

    def post(st, how):
        need(st.r["rsp"] == P("K", 0), f"ret uses RSP={st.r['rsp']!r}, not the caller's return slot")
        for r in ["rbp", "rbx", "r12", "r13", "r14", "r15"]:
            need(st.r[r] == f"k_{r}", f"{r}={st.r[r]!r} not the caller's callee-saved value")
        need(st.r["rax"] == ("zx32", ("ld", "EC", 24, 4, 0)), f"eax={st.r['rax']!r} is not exit_code")

    spec = dict(init=init, post=post, exits={"ret"}, kbases={"K", "EC", "TRAPSTK"}, call_seq=[],
                cr3_exit=lambda st, how: "K")
    c = Checker("exit_to_kernel", fns["exit_to_kernel"], spec)
    return c.run(init())


def has_err(name):
    g = re.search(r"exception_entry!\(%s, [^,]+, (\w+)\);" % name, TRAP_RS)
    if g:
        return g.group(1) == "true"
    return name in ("isr_page_fault", "isr_general_protection", "isr_double_fault")


def f_vec(name):
    srcins, _ = naked_src(TRAP_RS, name)
    for i in srcins:
        m = re.match(r"mov esi, (\d+)$", i)
        if m:
            return int(m.group(1))
    return None


def trap_spec(name, errcode, smap, slots):
    frame_off = -48 if errcode else -40
    srcins, syms = naked_src(TRAP_RS, name)
    seq = [syms[m.group(1)] for m in (re.match(r"call \{(\w+)\}", i) for i in srcins) if m]
    paranoid = "swapgs" in srcins
    vec = f_vec(name)
    if name in FAULT_VECTORS:
        need(vec == FAULT_VECTORS[name], f"{name}: unexpected vector {vec}")
        need(errcode == (vec in {10, 11, 12, 13, 14, 17}), f"{name}: incorrect error frame")

    def init():
        st = St()
        st.r = {r: f"i_{r}" for r in GPR}
        ax_trap_entry(st, frame_off)
        st.gs, st.kgs = "G0", "K0"
        st.df0 = st.ac0 = False
        st.vec, st.errcode = vec, errcode
        st.if0 = True  # interrupt gate (0x8E): delivery clears IF
        st.cr3 = "E"
        return st

    for cal in seq:
        if cal in CONTRACTS:
            continue
        if cal == "user_trap":
            def pre(st):
                need(st.facts.get(ENTRY_CS) is False,
                     "user_trap reachable without user-origin CS")
                need(st.r["rdi"] == P("TS", -40 - 120), "user_trap(frame) must point at PreemptFrame")
                need(st.r["rsi"] == st.vec, f"user_trap vector esi={st.r['rsi']!r}, IDT stub is {st.vec}")
                want = ("ld", "TS", -48, 8, 0) if st.errcode else 0
                need(st.r["rdx"] == want, f"user_trap err rdx={st.r['rdx']!r} want {want!r}")
                fa = getattr(st, "fxarea", None)
                need(fa is not None and st.r["rcx"] == P(*fa), "user_trap fx arg is not the FXSAVE area")
                need(st.r["rsp"] == P(*fa), "FXSAVE area must be at the call RSP (callee frame below)")
                need(getattr(st, "fxreset", False), "Rust entered with user FP state live (no fxrstor of the reset image)")
                need(disjoint(st, (fa[0], fa[1], 512), ("TS", -160, 160)), "FXSAVE area overlaps the frame")
            CONTRACTS[cal] = dict(pre=pre, mut=[("rdi", 160)], gs_mut_active=True)
        elif cal == "preempt_user":
            def pre(st):
                need(st.facts.get(ENTRY_CS) is False,
                     "preempt_user reachable without user-origin CS")
                need(st.r["rdi"] == P("TS", -40 - 120), "preempt_user(frame) must point at PreemptFrame")
            CONTRACTS[cal] = dict(pre=pre, mut=[("rdi", 160)], gs_mut_active=True)
        elif cal in ("handle_page_fault",):
            def pre(st):
                need(st.r["rsi"] == P("TS", -40), "&InterruptFrame")
                need(st.r["rdi"] == ("ld", "TS", -48, 8, 0), "error code arg")
            CONTRACTS[cal] = dict(pre=pre, mut=[("rsi", 40)])
        elif cal in ("handle_double_fault", "handle_general_protection"):
            def pre(st):
                need(st.r["rsi"] == P("TS", -40), "&InterruptFrame")
                need(st.r["rdi"] == ("ld", "TS", -48, 8, 0), "error code arg")
            CONTRACTS[cal] = dict(pre=pre)
        elif cal == "handle_breakpoint":
            def pre(st):
                need(st.r["rdi"] == P("TS", -40), "&InterruptFrame")
            CONTRACTS[cal] = dict(pre=pre)
        else:
            CONTRACTS[cal] = dict()

    def post(st, how):
        need(how == "iretq" or (how == "noreturn-call"), how)
        gs_ok = st.gs in ("G0", ("post", "preempt_user", "GS_BASE"), ("post", "user_trap", "GS_BASE"))
        if how == "iretq" and getattr(st, "fxarea", None) is not None:
            # FP state: the saved user image is reloaded, unless user_trap
            # returned nonzero after installing a new image itself.
            need(getattr(st, "fxrestored", False) or getattr(st, "uret_zero", None) is False,
                 "iretq with the kernel's reset FP state (user FXSAVE image not restored)")
        need((gs_ok and st.kgs == "K0") or how == "noreturn-call",
             f"GS pair at iretq ({st.gs!r},{st.kgs!r}) != entry pair (swapgs unpaired)")
        if how == "noreturn-call":
            if paranoid:
                need(s_kernel(st), "#DF handler entered without a kernel GS")
            return
        need(st.r["rsp"] == P("TS", -40), f"iretq RSP={st.r['rsp']!r} is not the hardware frame")
        for i, f in enumerate(FRAME):
            v = st.r[f]
            if isinstance(v, tuple) and v[0] == "post" and v[1] in ("preempt_user", "user_trap"):
                need(v == ("post", v[1], "TS", -160 + 8 * i), f"{f} from wrong PreemptFrame slot")
            else:
                need(v == f"i_{f}", f"{f}={v!r} not restored")

    def cr3_exit(st, how):
        if paranoid:
            need(st.cr3_entry is not None, "paranoid exit with the entry CR3 never resolved")
            return st.cr3_entry
        if st.cr3 == "E":
            return "E"  # CR3 never touched (and only the trap stack was accessed)
        need(st.ring3 is not None, "iretq without a frame-CS privilege test (KPTI exit)")
        return "U" if st.ring3 else "K"

    def s_kernel(st):
        return st.facts.get(("inslots", st.gs)) is True

    return dict(init=init, post=post, exits={"iretq", "noreturn-call"}, kbases={"TS"},
                call_seq=seq, smap=smap, slots=slots, paranoid=paranoid, fx_contract=True,
                global_writes=set(), cr3_exit=cr3_exit)


def db_spec(smap, slots):
    """isr_db (#DB on IST1): Ring 3 frames are moved to the RSP0 stack and
    continue in isr_exc_db (whose own trap contract then applies, with TS =
    R0); Ring 0 #DBs are dropped (paranoid CR3, GS untouched) or, at the
    stub's own first instruction, end in a noreturn kill on the RSP0 stack
    with a kernel GS."""
    spec = trap_spec("isr_db", False, smap, slots)
    base_post, base_cr3 = spec["post"], spec["cr3_exit"]

    def post(st, how):
        if how != "tailjmp":
            return base_post(st, how)
        need(st.r["rsp"] == P("R0", -40), f"tail RSP={st.r['rsp']!r} is not the relocated frame R0-40")
        for i in range(5):
            v = st.mem.get(("R0", -40 + 8 * i), (0, None))
            need(v == (8, ("ld", "TS", -40 + 8 * i, 8, 0)), f"relocated frame word {i} = {v!r}")
        for r in GPR:
            if r != "rsp":
                need(st.r[r] == f"i_{r}", f"{r}={st.r[r]!r} not restored before the tail jump")
        need((st.gs, st.kgs) == ("G0", "K0"), "GS pair changed before the tail jump")

    def cr3_exit(st, how):
        if how == "tailjmp":
            return "E"  # untouched: isr_exc_db's own KPTI entry switches
        return base_cr3(st, how)

    spec.update(post=post, cr3_exit=cr3_exit, exits={"iretq", "noreturn-call", "tailjmp"},
                kbases={"TS", "R0"}, paranoid=True, cs_keeps_cr3=True, rsp0_slot=True,
                tail="isr_exc_db")
    return spec


# --------------------------------------------------------------- driver ---
def compare_source(name, text, insns):
    srcins, syms = naked_src(text, name)
    b = [t.split()[0] if t.split()[0] != "lock" else "lock" for _, t in insns]
    sm = [x.split()[0] for x in srcins]
    sm = ["jcc" if x.startswith("j") and x != "jmp" else x for x in sm]
    b = ["jcc" if x.startswith("j") and x != "jmp" else x for x in b]
    need(sm == b, f"{name}: binary mnemonics differ from naked_asm! source\n src={sm}\n bin={b}")

    # Include statically unreachable calls, not only explored paths.
    for src, (_, txt) in zip(srcins, insns, strict=True):
        if src.startswith("call "):
            operand = re.fullmatch(r"call \{(\w+)\}", src)
            need(operand and operand[1] in syms, f"unbound call {src}")
            check_target(txt, syms[operand[1]])


# Mutation self-test: each mutant of the real binary instruction stream must be
# rejected, so no contract passes vacuously. (name, stub, mutate(insns)).
def _drop(pred, nth=0):
    def m(ins):
        hits = [i for i, (_, t) in enumerate(ins) if pred(t)]
        return ins[: hits[nth]] + ins[hits[nth] + 1:]
    return m


def _swap_pops(ins):
    i = next(i for i, (_, t) in enumerate(ins) if t.startswith("pop"))
    out = list(ins)
    out[i], out[i + 1] = out[i + 1], out[i]
    return out


def _sub(old, new, nth=0):
    def m(ins):
        hits = [i for i, (_, t) in enumerate(ins) if t.startswith(old)]
        out = list(ins)
        a, t = out[hits[nth]]
        out[hits[nth]] = (a, new)
        return out
    return m


def _invert_dispatch(ins, width="QWORD"):
    tests = {f"test   {width} PTR [rsp+{offset}],0x3" for offset in ("0x8", "0x10")}
    i = next(i for i, (_, t) in enumerate(ins) if t in tests) + 1
    a, branch = ins[i]
    assert branch.startswith("je ")
    return ins[:i] + [(a, "jne" + branch[2:])] + ins[i+1:]


def _redirect_call(ins):
    # Retain all mnemonics, branch structure and call order. Redirect to a
    # real but different handler that has its own valid entry contract.
    target, = (va for va, names in PROCEDURES.items() if names == [HANDLERS["preempt_user"]])
    return _sub("call ", f"call   {target:#x}")(ins)


def _redirect_debug(ins):
    target = ENTRY_START['isr_exc_db']
    hit, = [i for i, (_, t) in enumerate(ins)
            if t.split() == ['jmp', hex(target)]]
    out = list(ins)
    out[hit] = (ins[hit][0], f"jmp    {ENTRY_START['isr_exc_de']:#x}")
    return out


MUTANTS = [
    ("debug continuation redirected to divide error", "isr_db", _redirect_debug),
    ("syscall redirected to preempt_user", "syscall_entry", _redirect_call),
    ("page fault redirected to preempt_user", "isr_page_fault", _redirect_call),
    ("kernel debug trap takes user continuation", "isr_db", lambda ins: _invert_dispatch(ins, "BYTE")),
    *(("kernel fault enters user_trap", name, _invert_dispatch) for name in FAULT_VECTORS),
    ("kernel tick enters preemption", "isr_lapic_timer", _invert_dispatch),
    ("kernel IPI enters preemption", "isr_resched", _invert_dispatch),
    ("exit swapgs dropped", "syscall_entry", _drop(lambda t: t == "swapgs", 1)),
    ("entry swapgs dropped", "syscall_entry", _drop(lambda t: t == "swapgs", 0)),
    ("pop order swapped", "syscall_entry", _swap_pops),
    ("cld dropped", "syscall_entry", _drop(lambda t: t == "cld")),  # FMASK clears DF: must still pass
    ("sysret RSP from kernel stack", "syscall_entry", _drop(lambda t: t.startswith("mov    rsp,QWORD PTR gs:0x8"))),
    ("sysret RCX not reloaded", "syscall_entry", _drop(lambda t: t.startswith("pop    rcx"))),
    ("sysret R11 not reloaded", "syscall_entry", _drop(lambda t: t.startswith("pop    r11"))),
    ("misaligned dispatch call", "syscall_entry", _drop(lambda t: t.startswith("and    rsp"))),
    ("NMI exit swapgs dropped", "isr_nmi", _drop(lambda t: t == "swapgs", 1)),
    ("NMI entry swapgs dropped", "isr_nmi", _drop(lambda t: t == "swapgs", 0)),
    ("clac dropped", "isr_tlb_shootdown", _drop(lambda t: t == "clac")),
    ("cld dropped (trap)", "isr_page_fault", _drop(lambda t: t == "cld")),
    ("timer pops swapped", "isr_lapic_timer", _swap_pops),
    ("trampoline rax not zeroed", "enter_user_trampoline", _drop(lambda t: t.startswith("xor    rax"))),
    ("iret frame CS", "enter_user_trampoline", _sub("push   0x23", "push   0x8")),
    ("iret frame RFLAGS", "enter_user_trampoline", _sub("push   0x202", "push   0x3202")),
    ("return_rsp not saved", "resume_user_trampoline", _drop(lambda t: t.startswith("mov    QWORD PTR [rcx+0x10],rsp"))),
    ("iret_resume pops swapped", "iret_resume", _swap_pops),
    ("user FP image not restored", "isr_exc_ud", _drop(lambda t: t.startswith("fxrstor64 [rsp]"))),
    ("Rust runs on user FP state", "isr_page_fault", _drop(lambda t: t.startswith("fxrstor64 [rip"))),
    # (`and rsp,-16` alone is redundant: 64-bit interrupt delivery aligns RSP.)
    ("FXSAVE area misaligned", "isr_exc_ac", _sub("sub    rsp,0x200", "sub    rsp,0x1f8")),
    ("user_trap err from wrong slot", "isr_exc_ac", _drop(lambda t: t.startswith("xchg"))),
    ("user_trap frame clobbers rbp", "isr_general_protection", _drop(lambda t: t.startswith("mov    rsp,rbp"))),
    # KPTI CR3 switch
    ("KPTI: Rust on user CR3 (entry switch dropped)", "isr_page_fault", _drop(lambda t: t.startswith("mov    cr3"), 0)),
    ("KPTI: Ring 3 iretq on kernel CR3", "isr_lapic_timer", _drop(lambda t: t.startswith("mov    cr3"), 1)),
    ("KPTI: syscall dispatch on user CR3", "syscall_entry", _drop(lambda t: t.startswith("mov    cr3"), 0)),
    ("KPTI: sysret on kernel CR3", "syscall_entry", _drop(lambda t: t.startswith("mov    cr3"), 1)),
    ("KPTI: sysret loads kernel slot", "syscall_entry", _sub("mov    rsp,QWORD PTR gs:0x38", "mov    rsp,QWORD PTR gs:0x30")),
    ("KPTI: trampoline iretq on kernel CR3", "enter_user_trampoline", _drop(lambda t: t.startswith("mov    cr3"))),
    ("KPTI: resume pops unmapped img", "resume_user_trampoline", _drop(lambda t: t.startswith("lea    rsp,[r9"))),
    ("KPTI: iret_resume CR3 from kernel slot", "iret_resume", _sub("mov    rax,QWORD PTR [rax+0x38]", "mov    rax,QWORD PTR [rax+0x30]")),
    ("KPTI: NMI exit restore dropped", "isr_nmi", _drop(lambda t: t.startswith("mov    cr3"), 1)),
    ("KPTI: NMI restore slot not cleared", "isr_nmi", _drop(lambda t: t.startswith("xor    ecx,ecx"))),
    # IF=0 across the user-CR3 window (AP trampolines entered from `sti; hlt`)
    ("IF: enter trampoline cli dropped", "enter_user_trampoline", _drop(lambda t: t == "cli")),
    ("IF: resume trampoline cli dropped", "resume_user_trampoline", _drop(lambda t: t == "cli")),
    ("IF: iret_resume cli dropped", "iret_resume", _drop(lambda t: t == "cli")),
    # XSAVE/XRSTOR ordering and RFBM (enter_user_trampoline)
    ("XSAVE: header qword not zeroed", "enter_user_trampoline", _drop(lambda t: t.startswith("mov    QWORD PTR [rsp+0x220],0x0"))),
    ("XSAVE: RFBM edx not cleared", "enter_user_trampoline", _drop(lambda t: t.startswith("xor    edx,edx"), 0)),
    ("XRSTOR: RFBM edx not cleared", "enter_user_trampoline", _drop(lambda t: t.startswith("xor    edx,edx"), 1)),
    ("XRSTOR: RFBM eax wrong", "enter_user_trampoline", _sub("mov    eax,0x7", "mov    eax,0x3", 1)),
    ("XSAVE: parent FP state not saved", "enter_user_trampoline", _drop(lambda t: t.startswith("xsave64"))),
    ("KPTI: trap CR3 from user slot", "isr_tlb_shootdown", _sub("mov    rax,QWORD PTR [rsp+0x30]", "mov    rax,QWORD PTR [rsp+0x38]")),
    ("KPTI: user-CR3 load beyond the TSS slot block (unmapped)", "isr_tlb_shootdown", _sub("mov    rax,QWORD PTR [rsp+0x30]", "mov    rax,QWORD PTR [rsp+0x50]")),
    # #DB on IST1 (CVE-2018-8897 class)
    ("#DB: relocated frame misses RFLAGS", "isr_db", _drop(lambda t: t.startswith("mov    QWORD PTR [rax-0x18],rcx"))),
    ("#DB: Ring 3 RAX not restored", "isr_db", _drop(lambda t: t.startswith("pop    rax"), 0)),
    ("#DB: frame moved to the IST1 slot block (not RSP0)", "isr_db", _sub("mov    rax,QWORD PTR [rsp+0x50]", "lea    rax,[rsp+0x38]")),
    ("#DB: Ring 0 drop exits on the wrong CR3", "isr_db", _drop(lambda t: t.startswith("mov    cr3"), 1)),
    ("#DB: nested kill without a kernel GS", "isr_db", _drop(lambda t: t == "swapgs")),
    ("#DB: Ring 0 drop clobbers RAX", "isr_db", _drop(lambda t: t.startswith("pop    rax"), 1)),
    ("KPTI: user-CR3 store below the mapped frame page", "isr_tlb_shootdown",
     lambda ins: ins[:1] + [(ins[1][0], "mov    QWORD PTR [rsp-0x120],rax")] + ins[1:]),
]

# Source mutants of the TS-axiom premises (Verus tss_slot / TSS writes).
PREMISE_MUTANTS = [
    ("tss_slot alignment ensures dropped", "KPTI_PLAN_RS", "&& v & 0xf == 0 ", ""),
    ("tss_slot frame-room ensures dropped", "KPTI_PLAN_RS", "&& (start as int) + (ENTRY_FRAME_MAX as int) <= (v as int),", ","),
    ("BSP RSP0 written from a raw stack address", "TRAP_RS", "TSS.rsp[0] = slots.1;", "TSS.rsp[0] = top;"),
    ("AP NMI IST written from a raw stack address", "TRAP_RS",
     "(*tss).ist[(NMI_IST_INDEX - 1) as usize] = slots.2;", "(*tss).ist[(NMI_IST_INDEX - 1) as usize] = top(2);"),
    ("TSS slot sized by a non-KPTI constant", "TRAP_RS", "IST_PAGES * 4096, KPTI_SLOT_BYTES)", "IST_PAGES * 4096, 24)"),
    ("#DB: IST1 slot word 3 holds the IST1 value, not RSP0", "TRAP_RS",
     "add(3).write_volatile(slots.1)", "add(3).write_volatile(slots.0)"),
    ("#DB: AP never publishes its RSP0", "TRAP_RS",
     "record_slots(index, slots);\n            publish_db_rsp0(slots);", "record_slots(index, slots);"),
    ("#DB: gate without IST", "TRAP_RS",
     "interrupt_gate(isr_db as *const () as usize, DOUBLE_FAULT_IST_INDEX)", "interrupt_gate(isr_db as *const () as usize, 0)"),
]


def premise_selftest():
    global KPTI_PLAN_RS, TRAP_RS
    bad = 0
    if ts_axiom_premises():
        print(f"  FAIL TS premises do not hold unmutated: {ts_axiom_premises()}")
        return 1
    for what, var, old, new in PREMISE_MUTANTS:
        saved = (KPTI_PLAN_RS, TRAP_RS)
        text = globals()[var]
        if text.count(old) != 1:
            print(f"  FAIL premise mutant `{what}`: pattern not found once")
            bad += 1
            continue
        globals()[var] = text.replace(old, new)
        try:
            caught = bool(ts_axiom_premises())
        finally:
            KPTI_PLAN_RS, TRAP_RS = saved
        print(f"  {'OK  ' if caught else 'FAIL'} premise mutant `{what}`: {'rejected' if caught else 'accepted'}")
        bad += not caught
    return bad


def selftest(fns, jobs_for):
    bad = 0
    for what, stub, mut in MUTANTS:
        CHAIN.clear()
        spec, text = jobs_for(stub)
        try:
            c = Checker(stub, mut(fns[stub]), spec)
            c.run(spec["init"]())
            for _t, st in CHAIN:
                exit_to_kernel_check(fns, _t, st)
            ok = True
        except Fail:
            ok = False
        want_ok = what == "cld dropped"
        if ok != want_ok:
            bad += 1
            print(f"  FAIL mutant `{what}` on {stub}: {'accepted' if ok else 'rejected'}")
        else:
            print(f"  OK   mutant `{what}` on {stub}: {'accepted (expected)' if ok else 'rejected'}")
    return bad


def main():
    av = [a for a in sys.argv[1:] if not a.startswith("--")]
    rel = REL
    if "--build" in sys.argv:
        # Private target dir: the shared one is rebuilt by other agents.
        tdir = os.path.join(ROOT, "target/verify-entry-asm")
        subprocess.run(["rustup", "run", "stable", "cargo", "build", "--release", "-p", "boot-uefi",
                        "--target", "x86_64-unknown-uefi"], cwd=ROOT, check=True,
                       env=dict(os.environ, CARGO_TARGET_DIR=tdir))
        rel = os.path.join(tdir, "x86_64-unknown-uefi/release")
    efi = av[0] if av else os.path.join(rel, "boot-uefi.efi")
    pdb = av[1] if len(av) > 1 else os.path.join(rel, "boot_uefi.pdb")
    # dispatch_syscall: every normal return is plan_sysret's Sysret plan.
    d = SYSCALL_RS[SYSCALL_RS.index("fn dispatch_syscall("):]
    d = d[: d.index("\n    }\n")]
    need(re.search(r"\breturn\b", d) is None and d.count("plan_sysret(") == 1,
         "dispatch_syscall has a return path that bypasses plan_sysret")
    need(re.search(r"pub const XCR0_MANAGED: u64 = 0b111;", src("crates/hal/src/xstate_plan.rs")),
         "XSAVE area bound assumes XCR0_MANAGED = x87|SSE|AVX")
    # Gate type attributes: literal hex, or `plan::GATE_TYPE_ATTR` (trap_plan.rs).
    gp = re.search(r"pub const GATE_TYPE_ATTR: u8 = (0x[0-9A-Fa-f]+);", src("crates/hal/src/trap_plan.rs"))
    ga = [g if g.startswith("0x") else (gp.group(1) if gp else "unresolved")
          for g in re.findall(r"type_attr: (0x[0-9A-Fa-f]+|plan::GATE_TYPE_ATTR)", TRAP_RS)]
    need(ga and all(g.startswith("0x") and int(g, 16) == 0x8E for g in ga),
         f"IDT gate types {ga}: the IF=0 entry axiom needs interrupt gates (0x8E) only")
    for p in ts_axiom_premises():
        need(False, f"TS axiom premise: {p}")
    fns = load_functions(efi, pdb)
    smap = None
    # SMAP_ACTIVE / ENTRY_CPU addresses: taken from the first stub that
    # references them, then required identical everywhere.
    # (after the KPTI entry prologue: the first rip-relative cmp)
    smaps = {int(re.search(r"# (0x[0-9a-f]+)", t).group(1), 16)
             for n, ins in fns.items() if n.startswith("isr_")
             for t in [next((t for _, t in ins[:24] if t.startswith("cmp") and "rip" in t), "")] if t}
    need(len(smaps) == 1, f"SMAP flag address not unique: {smaps}")
    smap = smaps.pop()
    if "--with-usercopy" in sys.argv:
        from pathlib import Path
        copy_check = runpy.run_path(os.path.join(ROOT, 'scripts/verify-efi-usercopy.py'))['main']
        copy_flag = copy_check(Path(efi), Path(pdb))
        need(copy_flag == smap, f'usercopy/interrupt SMAP guard mismatch: {copy_flag:#x} != {smap:#x}')
        print(f"Verified common usercopy/interrupt SMAP guard at {smap:#x}")
    slots = {int(re.search(r"# (0x[0-9a-f]+)", t).group(1), 16)
             for n in ("isr_nmi", "isr_double_fault") for _, t in fns[n] if t.startswith("lea    rcx")}
    need(len(slots) == 1, f"ENTRY_CPU address not unique: {slots}")
    fails, total = 0, 0

    def jobs_for(stub):
        if stub == "isr_db":
            return db_spec(smap, slots), TRAP_RS
        if stub.startswith("isr_"):
            err = has_err(stub)
            return trap_spec(stub, err, smap, slots), TRAP_RS
        if stub == "syscall_entry":
            return syscall_spec(), SYSCALL_RS
        if stub == "iret_resume":
            return iret_resume_spec(), SYSCALL_RS
        return trampoline_spec(stub), SYSCALL_RS

    if "--selftest" in sys.argv:
        decode_selftest()
        bad = selftest(fns, jobs_for) + premise_selftest()
        print(f"verify-entry-asm selftest: {len(MUTANTS)} mutants + {len(PREMISE_MUTANTS)} premise mutants, {bad} failure(s)")
        sys.exit(1 if bad else 0)
    jobs = [("syscall_entry", SYSCALL_RS, syscall_spec()),
            ("iret_resume", SYSCALL_RS, iret_resume_spec()),
            ("enter_user_trampoline", SYSCALL_RS, trampoline_spec("enter_user_trampoline")),
            ("resume_user_trampoline", SYSCALL_RS, trampoline_spec("resume_user_trampoline"))]
    for n in sorted(fns):
        if n == "isr_db":
            jobs.append((n, TRAP_RS, db_spec(smap, slots)))
        elif n.startswith("isr_"):
            err = has_err(n)
            jobs.append((n, TRAP_RS, trap_spec(n, err, smap, slots)))
    need(set(fns) >= DISPATCH.keys() | {"syscall_entry", "iret_resume", "exit_to_kernel", "isr_nmi", "isr_db"}, "stubs missing from PDB")
    for name, text, spec in jobs:
        try:
            compare_source(name, text, fns[name])
            c = Checker(name, fns[name], spec)
            n = c.run(spec["init"]())
            total += n
            print(f"  OK   {name}: {n} path(s)")
        except Fail as e:
            fails += 1
            print(f"  FAIL {name}: {e}")
    for tname, st in CHAIN:
        try:
            compare_source("exit_to_kernel", SYSCALL_RS, fns["exit_to_kernel"])
            n = exit_to_kernel_check(fns, tname, st)
            total += n
            print(f"  OK   {tname} ; exit_to_kernel: {n} path(s), returns to caller with callee-saved regs, eax=exit_code")
        except Fail as e:
            fails += 1
            print(f"  FAIL {tname} ; exit_to_kernel: {e}")
    print(f"verify-entry-asm: {len(jobs) + len(CHAIN)} contracts, {total} paths, {fails} failure(s) [{efi}]")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
