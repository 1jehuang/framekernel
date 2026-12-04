#!/usr/bin/env python3
"""Translation validation of the lib.rs port I/O and kstack.rs stack switch in the built image.

`hal::outb`/`inb` are inlined into every caller and `run_on_boot_stack` is
the only RSP-from-register switch outside the entry stubs, so the source
text pins in `verify-asm-contracts.py` say nothing about the machine code.
This script disassembles the whole built UEFI image and checks:

  P. Every `in`/`out` through DX has a port that is a compile-time constant
     on EVERY path (backward reaching-definition dataflow over direct jumps;
     fails closed at function entries, indirect-jump targets and any other
     write to DX), and every such port, and every imm8 port, is in the HAL
     port allowlist below. No string port I/O (`ins`/`outs`) exists.
  C. COM1 (0x3F8..=0x3FF) and isa-debug-exit (0xF4) are accessed only with
     byte width (`al`); 0xF4 is only ever written, never read.
  E. isa-debug-exit is written at least once (exit_qemu exists) and COM1
     THR/LSR are reached (the console exists), so a vacuous image fails.
  K. Exactly one `mov rsp, R; xor ebp, ebp; call R2; ud2` sequence exists
     (`run_on_boot_stack`). R is defined in the same straight-line block by
     `lea R, [rip+..]` to T with T % 16 == 0, and the whole stack
     [T - BOOT_STACK_BYTES - PAGE, T) (guard page included) lies inside one
     writable, non-executable section; R2 is a `lea [rip]` into an
     executable section; RDI (the argument) is written before the switch.

Axioms (hardware, stated not proved): IN/OUT touch only the addressed port;
MOV RSP / CALL semantics.

usage: scripts/verify-port-asm.py [--selftest] EFI
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DX = r"\b(rdx|edx|dx|dl|dh)\b"
COM1 = set(range(0x3F8, 0x400))
DEBUG_EXIT = 0xF4
# Every port the HAL owns. COM1 (serial console), isa-debug-exit, legacy PIC
# (masking at boot), PIT ch2 + port 0x61 gate (TSC calibration), CMOS RTC,
# PCI configuration mechanism #1.
ALLOW = COM1 | {DEBUG_EXIT, 0x20, 0x21, 0xA0, 0xA1, 0x40, 0x41, 0x42, 0x43, 0x61,
                0x70, 0x71, 0xCF8, 0xCFC, 0xCFD, 0xCFE, 0xCFF}
PAGE = 4096


class Fail(Exception):
    pass


def need(c, msg):
    if not c:
        raise Fail(msg)


def boot_stack_bytes():
    s = open(os.path.join(ROOT, "crates/hal/src/kstack.rs")).read()
    m = re.search(r"pub const BOOT_STACK_BYTES: usize = (\d+) \* 1024;", s)
    need(m, "BOOT_STACK_BYTES not found in kstack.rs")
    return int(m.group(1)) * 1024


def disasm(efi):
    out = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", efi],
                         capture_output=True, text=True, check=True).stdout
    ins = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
        if m:
            ins.append((int(m.group(1), 16), re.sub(r"\s+", " ", m.group(2).strip())))
    return ins


def sections(efi):
    """(name, vma, virtual size, flags) from the PE section headers."""
    import struct
    b = open(efi, "rb").read()
    pe = struct.unpack_from("<I", b, 0x3C)[0]
    need(b[pe:pe + 4] == b"PE\0\0", "not a PE image")
    nsec, = struct.unpack_from("<H", b, pe + 6)
    optsz, = struct.unpack_from("<H", b, pe + 20)
    base, = struct.unpack_from("<Q", b, pe + 24 + 24)
    secs, off = [], pe + 24 + optsz
    for k in range(nsec):
        h = off + 40 * k
        name = b[h:h + 8].rstrip(b"\0").decode()
        vsize, rva = struct.unpack_from("<II", b, h + 8)
        ch, = struct.unpack_from("<I", b, h + 36)
        flags = ("CODE " if ch & 0x20000000 else "") + ("" if ch & 0x80000000 else "READONLY")
        secs.append((name, base + rva, vsize, flags))
    return secs


def section_of(secs, a, n=1):
    for s in secs:
        if s[1] <= a and a + n <= s[1] + s[2]:
            return s
    return None


def target(t):
    m = re.search(r"\b(?:j\w+|call) (?:0x)?([0-9a-f]+)$", t)
    return int(m.group(1), 16) if m else None


def rip_addr(t):
    m = re.search(r"# 0x([0-9a-f]+)", t)
    return int(m.group(1), 16) if m else None


NOFALL = ("jmp", "ret", "ud2", "int3", "hlt")


def cfg(ins):
    idx = {a: i for i, (a, _) in enumerate(ins)}
    preds = {i: [] for i in range(len(ins))}
    entries = set()
    for i, (a, t) in enumerate(ins):
        op = t.split(" ")[0]
        tg = target(t)
        if op == "call":
            if tg is not None and tg in idx:
                entries.add(idx[tg])
        elif op.startswith("j") and tg is not None and tg in idx:
            preds[idx[tg]].append(i)
        if i + 1 < len(ins) and not (op in NOFALL or op.startswith("ret")
                                     or (op == "jmp")):
            preds[i + 1].append(i)
    return preds, entries


def writes_dx(t):
    op, _, rest = t.partition(" ")
    if op in ("in", "out", "cmp", "test", "push") or op.startswith("j"):
        return False
    if op in ("call", "syscall", "cpuid", "rdtsc", "rdtscp", "rdmsr", "mul", "div", "imul",
              "idiv", "cqo", "cdq", "xgetbv"):
        return op not in ("imul",) or "," not in rest
    if op in ("xchg", "xadd", "cmpxchg"):
        return re.search(DX, rest) is not None
    dst = rest.split(",")[0]
    return re.search(DX, dst) is not None


def dx_const(ins, preds, entries, i):
    """Set of constant DX values reaching instruction i, or None (unknown)."""
    vals, seen, work = set(), set(), [i]
    while work:
        k = work.pop()
        ps = preds[k]
        if k in entries or not ps:
            return None
        for p in ps:
            if p in seen:
                continue
            seen.add(p)
            t = ins[p][1]
            m = re.match(r"mov (edx|dx|rdx),(0x[0-9a-f]+|\d+)$", t)
            if m:
                vals.add(int(m.group(2), 0))
            elif writes_dx(t):
                return None
            else:
                work.append(p)
    return vals


def check(ins, secs, stack_bytes):
    preds, entries = cfg(ins)
    n_sites, com1_seen, exit_seen = 0, set(), 0
    for i, (a, t) in enumerate(ins):
        op = t.split(" ")[0]
        need(not re.match(r"(rep )?(ins|outs)[bwd]?\b", t), f"{a:#x}: string port I/O `{t}`")
        if op not in ("in", "out"):
            continue
        n_sites += 1
        m = re.match(r"(in|out) (al|ax|eax),(dx|0x[0-9a-f]+)$|(in|out) (dx|0x[0-9a-f]+),(al|ax|eax)$", t)
        need(m, f"{a:#x}: unrecognised port instruction `{t}`")
        port_s = m.group(3) or m.group(5)
        width = m.group(2) or m.group(6)
        if port_s == "dx":
            ports = dx_const(ins, preds, entries, i)
            need(ports, f"{a:#x}: `{t}` port in DX is not a constant on every path")
        else:
            ports = {int(port_s, 16)}
        for p in ports:
            need(p in ALLOW, f"{a:#x}: `{t}` reaches port {p:#x} outside the HAL allowlist")
            if p in COM1 or p == DEBUG_EXIT:
                need(width == "al", f"{a:#x}: `{t}` accesses {p:#x} with width {width}")
            if p == DEBUG_EXIT:
                need(op == "out", f"{a:#x}: isa-debug-exit read")
                exit_seen += 1
            if p in COM1:
                com1_seen.add((op, p))
    need(exit_seen >= 1, "no isa-debug-exit write in the image")
    need(("out", 0x3F8) in com1_seen and ("in", 0x3FD) in com1_seen,
         "COM1 THR write / LSR read missing from the image")

    # K: the boot stack switch.
    sites = [i for i in range(len(ins) - 3)
             if re.match(r"mov rsp,(r\w+)$", ins[i][1])
             and ins[i + 1][1] == "xor ebp,ebp"
             and re.match(r"call (r\w+)$", ins[i + 2][1])
             and ins[i + 3][1] == "ud2"]
    need(len(sites) == 1, f"expected exactly 1 boot stack switch, found {len(sites)}")
    i = sites[0]
    r = re.match(r"mov rsp,(r\w+)$", ins[i][1]).group(1)
    r2 = re.match(r"call (r\w+)$", ins[i + 2][1]).group(1)
    defs, rdi = {}, False
    k = i - 1
    while k >= 0 and len(preds[k + 1]) == 1 and preds[k + 1][0] == k and k + 1 not in entries:
        t = ins[k][1]
        dst = t.partition(" ")[2].split(",")[0]
        if dst in (r, r2) and dst not in defs:
            defs[dst] = t
        if dst in ("rdi", "edi") and not rdi:
            rdi = True
        if r in defs and r2 in defs and rdi:
            break
        k -= 1
    need(r in defs and defs[r].startswith(f"lea {r},[rip+"), f"stack top {r} not a rip-relative lea: {defs.get(r)}")
    need(r2 in defs and defs[r2].startswith(f"lea {r2},[rip+"), f"call target {r2} not a rip-relative lea: {defs.get(r2)}")
    need(rdi, "argument register rdi not written before the stack switch")
    top, fn = rip_addr(defs[r]), rip_addr(defs[r2])
    need(top % 16 == 0, f"boot stack top {top:#x} not 16-byte aligned")
    lo = top - stack_bytes - PAGE
    s = section_of(secs, lo, stack_bytes + PAGE)
    need(s is not None, f"boot stack [{lo:#x}, {top:#x}) not inside one section")
    need("CODE" not in s[3] and "READONLY" not in s[3], f"boot stack in {s[0]} ({s[3].strip()})")
    fs = section_of(secs, fn)
    need(fs is not None and "CODE" in fs[3], f"boot entry {fn:#x} not in an executable section")
    return n_sites, top


def mutants(ins):
    def sub(pred, f, name):
        for j, (a, t) in enumerate(ins):
            if pred(t):
                m = list(ins)
                m[j] = (a, f(t))
                return name, m
        return name, None
    yield sub(lambda t: t == "mov dx,0xf4" or t == "mov edx,0xf4", lambda t: t.replace("0xf4", "0xf5"), "debug-exit port moved off 0xF4")
    yield sub(lambda t: re.match(r"mov (e?dx),0x3fd$", t), lambda t: t.replace("0x3fd", "0x3e8"), "COM1 LSR read hits COM3")
    yield sub(lambda t: t == "out dx,al", lambda t: "out dx,eax", "first port write widened to 32 bits")
    yield sub(lambda t: re.match(r"mov (e?dx),0x(cf8|61|70)$", t), lambda t: re.sub(r"mov (\w+),0x\w+", r"mov \1,ebx", t), "port from a register (not constant)")
    # stack switch: misaligned top, call through a loaded pointer, duplicated switch
    for j, (a, t) in enumerate(ins):
        if re.match(r"mov rsp,(r\w+)$", t) and j + 3 < len(ins) and ins[j + 1][1] == "xor ebp,ebp":
            r = t.split(",")[1]
            for k in range(j - 1, j - 8, -1):
                if ins[k][1].startswith(f"lea {r},[rip+"):
                    m = list(ins)
                    top = rip_addr(ins[k][1])
                    m[k] = (ins[k][0], re.sub(r"# 0x[0-9a-f]+", f"# {top + 8:#x}", ins[k][1]))
                    yield "boot stack top misaligned by 8", m
                    m = list(ins)
                    m[k] = (ins[k][0], re.sub(r"# 0x[0-9a-f]+", f"# {ins[0][0] + 0x90000:#x}", ins[k][1]))
                    yield "boot stack placed in executable .text", m
                    m = list(ins)
                    m[k] = (ins[k][0], f"mov {r},QWORD PTR [rip+0x10] # {top:#x}")
                    yield "boot stack top loaded from memory", m
                    break
            m = list(ins)
            m[j + 1] = (ins[j + 1][0], "xor ebx,ebx")
            yield "frame pointer not cleared (no switch site)", m
            m = list(ins) + [(ins[-1][0] + 1 + n, x[1]) for n, x in enumerate(ins[j - 4:j + 4])]
            yield "second stack switch", m
            break
    yield "string port I/O", list(ins) + [(ins[-1][0] + 1, "rep outsb dx,BYTE PTR ds:[rsi]")]


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    need(len(args) == 1, "usage: verify-port-asm.py [--selftest] EFI")
    efi = args[0]
    ins, secs, sb = disasm(efi), sections(efi), boot_stack_bytes()
    if "--selftest" in sys.argv:
        check(ins, secs, sb)
        bad = n = 0
        for name, m in mutants(ins):
            if m is None:
                continue
            n += 1
            try:
                check(m, secs, sb)
                print(f"  SURVIVED {name}")
                bad += 1
            except Fail as e:
                print(f"  killed   {name}: {e}")
        need(n >= 10, f"only {n} mutants applied (pattern drift)")
        print(f"verify-port-asm selftest: {n} mutants, {bad} surviving")
        sys.exit(1 if bad else 0)
    try:
        n, top = check(ins, secs, sb)
    except Fail as e:
        print(f"verify-port-asm: FAIL {e}")
        sys.exit(1)
    print(f"verify-port-asm: OK {n} port I/O sites constant + allowlisted (COM1/0xF4 byte-wide), "
          f"1 boot stack switch to {top:#x} [{efi}]")


if __name__ == "__main__":
    try:
        main()
    except Fail as e:
        print(f"verify-port-asm: FAIL {e}")
        sys.exit(1)
