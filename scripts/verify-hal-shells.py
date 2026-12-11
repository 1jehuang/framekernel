#!/usr/bin/env python3
"""Text-level contract check of the thin unsafe shells around the Verus-proved
cores of e1000, lib (COM1 / isa-debug-exit), kstack, memtype, hwcap, pagebuf,
rtc and boot (see docs/PROOF-COVERAGE.md, "Unsafe HAL modules").

Each shell's written contract (below, per module) pins exactly which
instructions / unsafe operations it may contain and which operands they may
use. Anything else (a new asm template, a write MSR, another port, an unsafe
block whose pointer is not computed by the proved core) fails closed.
This is a structural check of the source text, not a proof: the instruction
semantics and the direct map (`phys::ptr`) are trusted.

  scripts/verify-hal-shells.py            check the tree
  scripts/verify-hal-shells.py --mutants  also check that every mutant fails
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/hal/src"


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return "\n".join(re.sub(r"//.*$", "", l) for l in s.splitlines())


def balanced(s, i):
    """s[i] == '(' or '{': return the index after the matching close."""
    o = s[i]
    c = {"(": ")", "{": "}"}[o]
    d = 0
    while i < len(s):
        if s[i] == o:
            d += 1
        elif s[i] == c:
            d -= 1
            if d == 0:
                return i + 1
        i += 1
    raise ValueError("unbalanced")


def asm_calls(s):
    out = []
    for m in re.finditer(r"\basm!\s*\(", s):
        j = balanced(s, m.end() - 1)
        out.append(s[m.end():j - 1])
    return out


def templates(body):
    """The leading string-literal template lines (operands like in("dx") excluded)."""
    out = []
    pos = 0
    while True:
        m = re.compile(r'\s*"([^"]*)"\s*,?').match(body, pos)
        if not m:
            return out
        out.append(m.group(1).strip())
        pos = m.end()


def unsafe_blocks(s):
    out = []
    for m in re.finditer(r"\bunsafe\s*\{", s):
        j = balanced(s, m.end() - 1)
        out.append(" ".join(s[m.end():j - 1].split()))
    return out


def non_test(s):
    i = s.find("#[cfg(test)]")
    return s if i < 0 else s[:i]


def fail(errs, mod, msg):
    errs.append(f"{mod}: {msg}")


# ---- per-module contracts -------------------------------------------------

def check_lib(s, errs):
    """COM1 16550 + isa-debug-exit: only out/in/hlt; outb/inb are private and
    only ever called on COM1+0..5 or QEMU_DEBUG_EXIT; credit logic is the
    Verus-proved uart_tx::send."""
    a = s.index("mod arch {")
    arch = s[a:balanced(s, s.index("{", a))]
    for b in asm_calls(arch):
        for t in templates(b):
            if t not in ("out dx, al", "in al, dx", "hlt"):
                fail(errs, "lib", f"asm template {t!r} not in contract")
        if "nomem" not in b:
            fail(errs, "lib", "port asm without options(nomem)")
    if not re.search(r"const COM1: u16 = 0x3F8;", arch):
        fail(errs, "lib", "COM1 is not 0x3F8")
    if not re.search(r"const QEMU_DEBUG_EXIT: u16 = 0xF4;", arch):
        fail(errs, "lib", "QEMU_DEBUG_EXIT is not 0xF4")
    if re.search(r"pub\s+(unsafe\s+)?fn\s+(outb|inb)", arch):
        fail(errs, "lib", "outb/inb must stay private to arch")
    for m in re.finditer(r"\b(outb|inb)\(([^,)]*)", arch):
        if m.group(0).startswith(("outb(port", "inb(port")):
            continue
        port = m.group(2).strip()
        if not re.fullmatch(r"COM1( \+ [0-5])?|QEMU_DEBUG_EXIT", port):
            fail(errs, "lib", f"port operand {port!r} not in contract")
    batch = arch[arch.index("pub fn write_serial_batched"):arch.index("pub fn exit_qemu")]
    if "crate::uart_tx::send(&mut Com1, bytes)" not in batch or unsafe_blocks(batch) != [
        "if poll { while (inb(COM1 + 5) & 0x20) == 0 { core::hint::spin_loop(); } } outb(COM1, byte);"
    ]:
        fail(errs, "lib", "TX must emit the verified byte, polling THRE exactly when requested")


def check_rtc(s, errs):
    s = non_test(s)
    bodies = asm_calls(s)
    want = [("out dx, al", '0x70u16'), ("in al, dx", '0x71u16')]
    if len(bodies) != 2:
        fail(errs, "rtc", f"expected 2 asm statements, found {len(bodies)}")
    for b, (t, port) in zip(bodies, want):
        if templates(b)[:1] != [t] or f'in("dx") {port}' not in b or "nomem" not in b:
            fail(errs, "rtc", f"asm {b.strip()!r} is not `{t}` on {port} with nomem")
    if 'in("al") reg | 0x80' not in s:
        fail(errs, "rtc", "CMOS index write must keep NMI-disable (bit 7)")
    if "settled(a, snap()?)" not in s or "decode(a)" not in s:
        fail(errs, "rtc", "read() must use the proved settled/decode")


MSR_OK = {"0x277", "0xFE", "0x2FF", "0x200 + 2 * i as u32", "0x201 + 2 * i as u32"}


def check_memtype(s, errs):
    s = non_test(s)
    for b in asm_calls(s):
        for t in templates(b):
            if t not in ("rdmsr", "mov {}, cr0"):
                fail(errs, "memtype", f"asm template {t!r} not in contract (read-only)")
        if "nomem" not in b:
            fail(errs, "memtype", "asm without nomem")
    for m in re.finditer(r"rdmsr\(([^()]*(?:\([^()]*\))?[^()]*)\)", s):
        if m.group(1).strip() not in MSR_OK and m.group(1).strip() != "msr: u32":
            fail(errs, "memtype", f"rdmsr of {m.group(1)!r} not in contract")
    if ".min(MAX_VAR)" not in s or "MAX_VAR: usize = 16" not in s:
        fail(errs, "memtype", "nvar must be clamped to MAX_VAR (16) before indexing")


def check_hwcap(s, errs):
    s = non_test(s)
    b = asm_calls(s)
    if len(b) != 1 or templates(b[0]) != ["mov {}, cr4"] or "nomem" not in b[0]:
        fail(errs, "hwcap", "must contain exactly one `mov {}, cr4` read with nomem")
    if "hwcap2_from_cr4(cr4)" not in s:
        fail(errs, "hwcap", "CR4 value must go through the proved hwcap2_from_cr4")


def check_kstack(s, errs):
    s = non_test(s)
    b = asm_calls(s)
    if len(b) != 1 or templates(b[0]) != ["mov rsp, {top}", "xor ebp, ebp", "call {f}", "ud2"] \
            or "noreturn" not in b[0]:
        fail(errs, "kstack", "stack switch must be exactly mov rsp/xor ebp/call/ud2, noreturn")
    if "!ENTERED.swap(true" not in s:
        fail(errs, "kstack", "boot stack must be entered at most once (ENTERED swap)")
    if "(PAGE + BOOT_STACK_BYTES) % 4096 == 0" not in s or "align(4096)" not in s:
        fail(errs, "kstack", "stack top alignment const-assert missing")
    if "guard_hit(crate::phys::v2p(rsp), crate::phys::v2p(g))" not in s or "guard_slot(i, AP_GUARDS.len())" not in s:
        fail(errs, "kstack", "guard lookup/registration must use the proved guard_hit/guard_slot")


def check_pagebuf(s, errs):
    s = non_test(s)
    blocks = unsafe_blocks(s)
    want = [
        "core::slice::from_raw_parts(self.view() as *const u8, LEN)",
        "core::slice::from_raw_parts_mut(self.view() as *mut u8, LEN)",
    ]
    if blocks != want:
        fail(errs, "pagebuf", f"unsafe blocks differ from the two LEN-bounded frame views: {blocks}")
    if "const LEN: usize = PAGE_SIZE as usize;" not in s or "const PAGE_SIZE: u64 = 4096;" not in s:
        fail(errs, "pagebuf", "LEN must equal the 4 KiB frame size")
    if "frame: crate::mm::PhysFrame" not in s:
        fail(errs, "pagebuf", "backing must be one owned PhysFrame")
    if "crate::pagebuf_view::view_base(self.frame.addr(), crate::phys::offset())" not in s:
        fail(errs, "pagebuf", "view must be the Verus-proved pagebuf_view::view_base of the owned frame")


E1000_OK = [
    # MMIO: address only from the Verus-proved ring::reg_addr (checked below).
    r"core::ptr::(read|write)_volatile\(crate::phys::ptr::<u32>\(addr\)(, val)?\)",
    r"core::ptr::read_volatile\(Self::desc_ptr\(&self\.(rx|tx)_ring, (i|self\.tx_next)\)\)",
    r"core::ptr::write_volatile\(Self::desc_ptr\(&(self|nic)\.(rx|tx)_ring, i\), (d|t|fresh)\)",
    # TX copy: length from tx_len; RX copy: length from rx_plan.
    r"core::ptr::copy_nonoverlapping\( frame\.as_ptr\(\), crate::phys::ptr::<u8>\(addr\), usize::from\(len\), \)",
    r"core::ptr::copy_nonoverlapping\( crate::phys::ptr::<u8>\(rb\) as \*const u8, out\.as_mut_ptr\(\), len, \)",
]


def check_e1000(s, errs):
    s = non_test(s)
    for b in unsafe_blocks(s):
        if not any(re.fullmatch(p, b) for p in E1000_OK):
            fail(errs, "e1000", f"unsafe block not in contract: {b}")
    if "ring.addr() + self::ring::desc_offset(i)" not in s:
        fail(errs, "e1000", "desc_ptr must use the proved desc_offset")
    if "ring::buf_loc(i % RING_LEN)" not in s:
        fail(errs, "e1000", "buf_addr must use the proved buf_loc")
    for expr in ('let len = ring::tx_len(frame.len()).ok_or("e1000 frame length out of range")?;',
                 'if !self.gate(addr, u64::from(len))', 'encode_tx_desc(addr, len)'):
        if expr not in s:
            fail(errs, "e1000", "TX grant, copy and descriptor must use tx_len")
    if not re.search(r"if let Some\(len\) = plan\.copy \{\s*unsafe \{\s*core::ptr::copy_nonoverlapping\(\s*crate::phys::ptr::<u8>\(rb\)", s) \
            or not re.search(r"ring::rx_plan\(\s*res,\s*out\.len\(\),", s):
        fail(errs, "e1000", "receive must follow the proved rx_plan")
    if s.count("let Some(addr) = ring::reg_addr(self.bar0, reg) else {") != 2:
        fail(errs, "e1000", "rd/wr MMIO address must come from the proved ring::reg_addr")
    if "!hypervisor_present()" not in s:
        fail(errs, "e1000", "driver must refuse bare metal")


def check_boot(s, errs):
    s = non_test(s)
    blocks = unsafe_blocks(s)
    allowed = {"*SLOT.key.get() = *k", "*p", "core::ptr::write_volatile(p, [0; 32])", "*SLOT.key.get()"}
    for b in blocks:
        if b not in allowed:
            fail(errs, "boot", f"unsafe block not in contract: {b}")
    if "if !cas(Op::SetClaim, Ordering::Acquire)" not in s or "if !cas(Op::TakeClaim, Ordering::Acquire)" not in s:
        fail(errs, "boot", "key bytes must only be touched after winning the proved CAS step")
    if "match push_plan(n, MAX_MEMORY_REGIONS" not in s:
        fail(errs, "boot", "push_usable_region must follow the proved push_plan")


CHECKS = {
    "lib.rs": check_lib,
    "rtc.rs": check_rtc,
    "memtype.rs": check_memtype,
    "hwcap.rs": check_hwcap,
    "kstack.rs": check_kstack,
    "pagebuf.rs": check_pagebuf,
    "e1000.rs": check_e1000,
    "boot.rs": check_boot,
}

# (file, old, new, what): each must make the check FAIL.
MUTANTS = [
    ("lib.rs", 'asm!("hlt"', 'asm!("cli; hlt"', "lib: extra instruction"),
    ("lib.rs", "outb(QEMU_DEBUG_EXIT, code)", "outb(0x80, code)", "lib: foreign port"),
    ("lib.rs", "if poll {", "if !poll {", "lib: omit requested THRE poll"),
    ("rtc.rs", 'in("dx") 0x71u16', 'in("dx") 0x72u16', "rtc: wrong data port"),
    ("rtc.rs", "reg | 0x80", "reg", "rtc: NMI re-enabled"),
    ("memtype.rs", 'asm!("rdmsr"', 'asm!("wrmsr"', "memtype: MSR write"),
    ("memtype.rs", ".min(MAX_VAR)", "", "memtype: nvar unclamped"),
    ("hwcap.rs", "nomem, nostack, preserves_flags", "nostack, preserves_flags", "hwcap: asm may touch memory"),
    ("kstack.rs", "!ENTERED.swap(true", "!ENTERED.load(", "kstack: entered twice"),
    ("kstack.rs", "guard_hit(crate::phys::v2p(rsp), crate::phys::v2p(g))",
     "crate::phys::v2p(rsp) == crate::phys::v2p(g)", "kstack: guard lookup bypasses guard_hit"),
    ("kstack.rs", "match guard_slot(i, AP_GUARDS.len())", "match Some(i)",
     "kstack: registration bypasses guard_slot"),
    ("pagebuf.rs", "const LEN: usize = PAGE_SIZE as usize;", "const LEN: usize = 2 * PAGE_SIZE as usize;", "pagebuf: view past the frame"),
    ("e1000.rs", "self.gate(addr, u64::from(len))", "self.gate(addr, 1)", "e1000: TX grant shorter than descriptor"),
    ("e1000.rs", "ring.addr() + self::ring::desc_offset(i)", "ring.addr() + (i * 16) as u64", "e1000: unreduced descriptor index"),
    ("e1000.rs", "if let Some(len) = plan.copy {\n                // SAFETY", "if let Some(len) = Some(out.len()) {\n                // SAFETY", "e1000: RX copy length not from rx_plan"),
    ("e1000.rs", "fn wr(&self, reg: u64, val: u32) {\n        let Some(addr) = ring::reg_addr(self.bar0, reg) else {\n            return;\n        };", "fn wr(&self, reg: u64, val: u32) {\n        let addr = self.bar0 + reg;", "e1000: MMIO write address not from reg_addr"),
    ("pagebuf.rs", "crate::pagebuf_view::view_base(self.frame.addr(), crate::phys::offset())", "crate::pagebuf_view::view_base(self.frame.addr() + 4096, crate::phys::offset())", "pagebuf: view of another frame"),
    ("boot.rs", "if !cas(Op::SetClaim, Ordering::Acquire)", "if false", "boot: key written without claim"),
]


def run(srcs):
    errs = []
    for f, chk in CHECKS.items():
        chk(strip_comments(srcs[f]), errs)
    return errs


def main():
    srcs = {f: (SRC / f).read_text() for f in CHECKS}
    errs = run(srcs)
    for e in errs:
        print(f"[hal-shells] FAIL {e}")
    ok = not errs
    if ok:
        print(f"[hal-shells] PASS {len(CHECKS)} shell contracts")
    if "--mutants" in sys.argv:
        for f, old, new, what in MUTANTS:
            if srcs[f].count(old) != 1:
                print(f"[hal-shells] FAIL mutant pattern not unique: {what}")
                ok = False
                continue
            m = dict(srcs)
            m[f] = srcs[f].replace(old, new)
            if run(m):
                print(f"[hal-shells] killed mutant: {what}")
            else:
                print(f"[hal-shells] FAIL mutant survived: {what}")
                ok = False
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
