#!/usr/bin/env python3
"""K-c: CR3/paging model of the AP boot trampoline (crates/hal/src/smp.rs).

The trampoline is raw machine code in `CODE16`/`GUARD`/`CODE64`, so neither
rustc nor verify-entry-asm.py sees it. This decodes those exact byte arrays
(a strict whitelist: any other encoding fails closed) and symbolically
executes every path from the SIPI (real mode, CS:IP = page:0) with a small
control-register state machine. Contract, on every path:

  * `cli` is the first instruction and IF stays 0 (no `sti`, `iret`, `popf`).
  * CR3 is written exactly once, from the 32-bit mailbox slot MB_CR3, while
    paging is still off, after CR4.PAE and before EFER.LME / CR0.PG.
  * Paging turns on (CR0.PG|PE) only with PAE, LME and that CR3 in place, and
    the far jump lands in 64-bit code (selector 0x08) at CODE64_OFF.
  * Long-mode code writes no control register and no MSR except IA32_APIC_BASE
    with only the x2APIC enable bit added; it stores only to the mailbox
    progress byte and the one-shot claim word.
  * Every path either parks (`hlt; jmp hlt`) or reaches `jmp rax` with
    RAX = mailbox entry, RSP = mailbox stack, CR3 still the mailbox root,
    and only after winning the `lock cmpxchg` claim.
  * Source side: smp.rs never writes CR3 (no `mov cr3`), and the mailbox root
    is the BSP's own CR3 read in Rust code, which verify-entry-asm.py proves
    is the kernel root ("every call into Rust runs on the kernel CR3"); the
    Kani proof `prove_boot_page_consistent` proves that value lands in MB_CR3.

So an AP enters Rust on the kernel page tables and switches to any user root
only through the entry stubs verify-entry-asm.py already covers.

usage: scripts/verify-ap-trampoline.py [--mutants]
"""
import re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SMP = "crates/hal/src/smp.rs"


class Fail(Exception):
    pass


def consts(src):
    c = {}
    for n, v in re.findall(r"const (\w+): (?:u64|usize|u32) = (0x[0-9A-Fa-f_]+|\d+);", src):
        c[n] = int(v.replace("_", ""), 0)
    return c


def code(src, name):
    m = re.search(rf"const {name}: \[u8; (\d+)\] = \[(.*?)\];", src, re.S)
    if not m:
        raise Fail(f"{name} not found")
    body = re.sub(r"//[^\n]*", "", m.group(2))
    b = [int(x, 16) for x in re.findall(r"0x([0-9A-Fa-f]{1,2})\b", body)]
    if len(b) != int(m.group(1)):
        raise Fail(f"{name}: {len(b)} bytes, declared {m.group(1)}")
    return b


def u(b, i, n):
    return int.from_bytes(bytes(b[i:i + n]), "little")


def decode(b, i, mode):
    """Return (mnemonic, args, length); whitelist only."""
    t = b[i:i + 12] + [None] * 12
    if mode == 16:
        if t[0] == 0xFA: return ("cli", (), 1)
        if t[:2] == [0x31, 0xC0]: return ("zero_eax", (), 2)
        if t[0] == 0x8E and t[1] in (0xD8, 0xC0, 0xD0): return ("mov_seg", (), 2)
        if t[:2] == [0xC6, 0x06]: return ("store8", (u(b, i + 2, 2), t[4]), 5)
        if t[:3] == [0x0F, 0x01, 0x16]: return ("lgdt", (u(b, i + 3, 2),), 5)
        if t[:3] == [0x0F, 0x20, 0xE0]: return ("rd_cr4", (), 3)
        if t[:3] == [0x0F, 0x20, 0xC0]: return ("rd_cr0", (), 3)
        if t[:3] == [0x0F, 0x22, 0xE0]: return ("wr_cr4", (), 3)
        if t[:3] == [0x0F, 0x22, 0xD8]: return ("wr_cr3", (), 3)
        if t[:3] == [0x0F, 0x22, 0xC0]: return ("wr_cr0", (), 3)
        if t[:3] == [0x66, 0x83, 0xC8]: return ("or_eax", (t[3],), 4)
        if t[:2] == [0x66, 0x0D]: return ("or_eax", (u(b, i + 2, 4),), 6)
        if t[:2] == [0x66, 0xA1]: return ("load_eax", (u(b, i + 2, 2), 4), 4)
        if t[:2] == [0x66, 0xB9]: return ("mov_ecx", (u(b, i + 2, 4),), 6)
        if t[:2] == [0x0F, 0x32]: return ("rdmsr", (), 2)
        if t[:2] == [0x0F, 0x30]: return ("wrmsr", (), 2)
        if t[0] == 0xEA: return ("ljmp", (u(b, i + 1, 2), u(b, i + 3, 2)), 5)
    else:
        if t[0] == 0xB9: return ("mov_ecx", (u(b, i + 1, 4),), 5)
        if t[0] == 0xBA: return ("mov_edx", (u(b, i + 1, 4),), 5)
        if t[:2] == [0x0F, 0x32]: return ("rdmsr", (), 2)
        if t[:2] == [0x0F, 0x30]: return ("wrmsr", (), 2)
        if t[0] == 0xA9: return ("test_eax", (u(b, i + 1, 4),), 5)
        if t[0] in (0x74, 0x75, 0x73, 0xEB):
            rel = t[1] - 256 if t[1] >= 128 else t[1]
            return ({0x74: "jz", 0x75: "jnz", 0x73: "jae", 0xEB: "jmp"}[t[0]], (i + 2 + rel,), 2)
        if t[:3] == [0x80, 0x3C, 0x25]: return ("cmp_byte", (u(b, i + 3, 4), t[7]), 8)
        if t[0] == 0x0D: return ("or_eax", (u(b, i + 1, 4),), 5)
        if t[0] == 0x25: return ("and_eax", (u(b, i + 1, 4),), 5)
        if t[0] == 0x3D: return ("cmp_eax", (u(b, i + 1, 4),), 5)
        if t[:4] == [0x48, 0xC1, 0xE2, 0x20]: return ("shl_rdx32", (), 4)
        if t[:3] == [0x48, 0x09, 0xD0]: return ("or_rax_rdx", (), 3)
        if t[:3] == [0x8B, 0x40, 0x20]: return ("load_eax_rax20", (), 3)
        if t[:3] == [0xC1, 0xE8, 0x18]: return ("shr_eax24", (), 3)
        if t[:5] == [0xF0, 0x0F, 0xB1, 0x14, 0x25]: return ("claim", (u(b, i + 5, 4),), 9)
        if t[:3] == [0xC6, 0x04, 0x25]: return ("store8", (u(b, i + 3, 4), t[7]), 8)
        if t[:2] == [0x66, 0xB8]: return ("mov_ax", (u(b, i + 2, 2),), 4)
        if t[0] == 0x8E and t[1] in (0xD8, 0xC0, 0xD0): return ("mov_seg", (), 2)
        if t[:4] == [0x48, 0x8B, 0x24, 0x25]: return ("load_rsp", (u(b, i + 4, 4),), 8)
        if t[:4] == [0x48, 0x8B, 0x04, 0x25]: return ("load_rax", (u(b, i + 4, 4),), 8)
        if t[:2] == [0xFF, 0xE0]: return ("jmp_rax", (), 2)
        if t[0] == 0xF4: return ("hlt", (), 1)
    raise Fail(f"undecodable byte {b[i]:#04x} at +{i:#x} in {mode}-bit code (whitelist)")


EFER, APIC_BASE = 0xC0000080, 0x1B


def check(src):
    c = consts(src)
    T, off = c["TRAMPOLINE_ADDR"], c["CODE64_OFF"]
    mb = {k: T + c[k] for k in ("MB_CR3", "MB_ENTRY", "MB_STACK", "MB_CLAIM", "MB_PROGRESS")}
    c16, c64 = code(src, "CODE16"), code(src, "GUARD") + code(src, "CODE64")
    if len(c16) > off:
        raise Fail("CODE16 overlaps CODE64_OFF")
    if re.search(r'"[^"\n]*mov\s+cr3', re.sub(r"//[^\n]*", "", src)):
        raise Fail("smp.rs writes CR3 outside the trampoline mailbox root")
    if not re.search(r'asm!\("mov \{\}, cr3", out\(reg\) cr3', src) or \
            "build_boot_page(cr3, ap_entry64" not in src:
        raise Fail("mailbox root is not the BSP's own CR3 read")

    init = dict(mode=16, ip=0, if0=False, pe=False, pg=False, pae=False, lme=False,
                cr3=None, cr3w=0, eax=None, ecx=None, edx=None, rax=None, rsp=None,
                zf=None, cf=None, claimed=False, progress=0, first=True, steps=0)
    work, ends = [init], []
    while work:
        s = work.pop()
        while True:
            s["steps"] += 1
            if s["steps"] > 500:
                raise Fail("path does not terminate")
            b = c16 if s["mode"] == 16 else c64
            if not 0 <= s["ip"] < len(b):
                raise Fail(f"control leaves the trampoline at +{s['ip']:#x}")
            mn, a, ln = decode(b, s["ip"], s["mode"])
            if s["first"] and mn != "cli":
                raise Fail("first instruction is not cli")
            s["first"] = False
            if mn not in ("cli",) and not s["if0"]:
                raise Fail(f"{mn} with IF possibly set")
            nxt = s["ip"] + ln
            wr_cr = mn.startswith("wr_cr")
            if wr_cr and s["mode"] == 64:
                raise Fail(f"long-mode code writes a control register ({mn})")
            if mn == "cli": s["if0"] = True
            elif mn == "zero_eax": s["eax"] = 0
            elif mn in ("mov_seg", "lgdt", "mov_ax"): pass
            elif mn == "store8":
                addr = a[0]
                if addr != mb["MB_PROGRESS"]:
                    raise Fail(f"store to {addr:#x}, not the mailbox progress byte")
                s["progress"] = a[1]
            elif mn == "rd_cr4": s["eax"] = ("cr4", 0)
            elif mn == "rd_cr0": s["eax"] = ("cr0", 0)
            elif mn == "or_eax":
                v = s["eax"]
                s["eax"] = (v[0], v[1] | a[0]) if isinstance(v, tuple) and v[0] in ("cr4", "cr0", "msr") else None
            elif mn == "wr_cr4":
                v = s["eax"]
                if not (isinstance(v, tuple) and v[0] == "cr4"):
                    raise Fail("CR4 loaded from a non-CR4 value")
                s["pae"] = bool(v[1] & 0x20)
            elif mn == "load_eax":
                s["eax"] = ("mem", a[0])
            elif mn == "wr_cr3":
                if s["eax"] != ("mem", mb["MB_CR3"]):
                    raise Fail("CR3 not loaded from the mailbox MB_CR3 slot")
                if s["pg"] or s["lme"]:
                    raise Fail("CR3 written after LME/PG")
                if not s["pae"]:
                    raise Fail("CR3 written before CR4.PAE")
                s["cr3"], s["cr3w"] = "mb", s["cr3w"] + 1
            elif mn == "mov_ecx": s["ecx"] = a[0]
            elif mn == "mov_edx": s["edx"] = a[0]
            elif mn == "rdmsr":
                s["eax"], s["edx"] = ("msr", 0, s["ecx"]), "msrhi"
                s["eax"] = ("msr", 0)
                s["msr"] = s["ecx"]
            elif mn == "wrmsr":
                v = s["eax"]
                if not (isinstance(v, tuple) and v[0] == "msr" and s.get("msr") == s["ecx"]):
                    raise Fail("wrmsr of a value not read from that MSR")
                if s["mode"] == 16:
                    if s["ecx"] != EFER or v[1] != 0x100:
                        raise Fail("real-mode wrmsr is not EFER |= LME")
                    if s["cr3"] != "mb":
                        raise Fail("EFER.LME before CR3")
                    s["lme"] = True
                else:
                    if s["ecx"] != APIC_BASE or v[1] != 0x400:
                        raise Fail("long-mode wrmsr is not IA32_APIC_BASE |= x2APIC enable")
            elif mn == "wr_cr0":
                v = s["eax"]
                if not (isinstance(v, tuple) and v[0] == "cr0"):
                    raise Fail("CR0 loaded from a non-CR0 value")
                if v[1] & 0x80000001 != 0x80000001:
                    raise Fail("CR0 write does not enable PG|PE")
                if not (s["pae"] and s["lme"] and s["cr3"] == "mb" and s["cr3w"] == 1):
                    raise Fail("paging enabled without PAE, LME and the mailbox CR3")
                s["pg"] = s["pe"] = True
            elif mn == "ljmp":
                if not s["pg"]:
                    raise Fail("far jump to 64-bit code before paging")
                if a != (T + off, 0x08):
                    raise Fail(f"far jump to {a[1]:#x}:{a[0]:#x}, not 0x08:CODE64_OFF")
                s["mode"], nxt = 64, 0
            elif mn in ("test_eax", "cmp_byte", "cmp_eax"):
                s["zf"] = s["cf"] = None  # unknown: fork at the branch
            elif mn in ("and_eax", "shl_rdx32", "or_rax_rdx", "load_eax_rax20", "shr_eax24"):
                s["eax"] = s["rax"] = None
            elif mn == "claim":
                if a[0] != mb["MB_CLAIM"]:
                    raise Fail("claim cmpxchg is not on the mailbox claim word")
                s["zf"] = "claim"
            elif mn in ("jz", "jnz", "jae"):
                take = dict(s, ip=a[0], claimed=s["claimed"] or (mn == "jz" and s["zf"] == "claim"))
                work.append(take)
            elif mn == "jmp": nxt = a[0]
            elif mn == "load_rsp":
                if a[0] != mb["MB_STACK"]:
                    raise Fail("RSP not from the mailbox stack slot")
                s["rsp"] = "mb"
            elif mn == "load_rax":
                s["rax"] = "entry" if a[0] == mb["MB_ENTRY"] else None
            elif mn == "hlt":
                n2 = decode(b, nxt, 64)
                if n2[0] != "jmp" or n2[1][0] != s["ip"]:
                    raise Fail("hlt is not a park loop")
                ends.append(("park", s))
                break
            elif mn == "jmp_rax":
                if s["rax"] != "entry" or s["rsp"] != "mb":
                    raise Fail("jmp rax without mailbox entry/stack")
                if not s["claimed"]:
                    raise Fail("enters Rust without winning the claim")
                if s["cr3"] != "mb" or s["cr3w"] != 1 or not s["pg"] or s["mode"] != 64:
                    raise Fail("enters Rust off the mailbox root / not in long mode")
                if s["progress"] != 2:
                    raise Fail("progress byte not 2 at entry")
                ends.append(("enter", s))
                break
            else:
                raise Fail(f"no semantics for {mn}")
            s["ip"] = nxt
    if not any(k == "enter" for k, _ in ends):
        raise Fail("no path reaches the Rust entry")
    return len(ends)


MUTANTS = [
    ("        0xFA,                               // cli\n", "        0x90,                               // cli\n", "cli dropped"),
    ("0x66, 0xA1, 0x00, 0x8F,", "0x66, 0xA1, 0x08, 0x8F,", "CR3 loaded from the entry slot"),
    ("0x66, 0x83, 0xC8, 0x20,", "0x66, 0x83, 0xC8, 0x00,", "PAE not set before CR3/PG"),
    ("0x66, 0x0D, 0x00, 0x01, 0x00, 0x00, // or eax, 0x100 (LME)", "0x66, 0x0D, 0x00, 0x00, 0x00, 0x00, // or eax, 0x100 (LME)", "LME not set"),
    ("0x66, 0x0D, 0x01, 0x00, 0x00, 0x80,", "0x66, 0x0D, 0x01, 0x00, 0x00, 0x00,", "PG not enabled"),
    ("0xEA, 0x80, 0x80, 0x08, 0x00,", "0xEA, 0x80, 0x80, 0x10, 0x00,", "far jump through the data selector"),
    ("0x48, 0x8B, 0x24, 0x25, 0x10, 0x8F, 0x00, 0x00, // mov rsp", "0x48, 0x8B, 0x24, 0x25, 0x08, 0x8F, 0x00, 0x00, // mov rsp", "RSP from the wrong slot"),
    ("0x74, 0x03,                                     // je ok", "0x75, 0x03,                                     // je ok", "enters Rust after losing the claim"),
    ("0x0d, 0x00, 0x04, 0x00, 0x00,                   // or eax,0x400", "0x0d, 0x00, 0x00, 0x00, 0x00,                   // or eax,0x400", "long-mode wrmsr disables nothing/enables wrong bit"),
    ('asm!("mov {}, cr3", out(reg) cr3', 'asm!("mov cr3, {}", in(reg) cr3', "smp.rs writes CR3"),
]


def main():
    src = (ROOT / SMP).read_text()
    try:
        n = check(src)
    except Fail as e:
        print(f"[ap-trampoline] FAIL {e}")
        return 1
    print(f"[ap-trampoline] OK: {n} paths, one CR3 load from MB_CR3 before PAE/LME/PG paging-on")
    if "--mutants" in sys.argv:
        for old, new, why in MUTANTS:
            if src.count(old) != 1:
                print(f"[ap-trampoline] mutant anchor not unique: {why}")
                return 1
            try:
                check(src.replace(old, new))
            except Fail as e:
                print(f"[ap-trampoline] killed mutant: {why} ({e})")
                continue
            print(f"[ap-trampoline] SURVIVED mutant: {why}")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
