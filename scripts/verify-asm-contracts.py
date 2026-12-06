#!/usr/bin/env python3
"""Text contract for the small trusted asm blocks that no prover models.

Every `asm!` in the listed files must match exactly one allowlisted
(instruction text, operands, options) shape, and every COM1/debug-exit port
access must hit a fixed 16550 / isa-debug-exit port. A new asm block, a
changed instruction or a dropped `nomem`/`nostack` fails the gate.
The data-dependent logic feeding these blocks is Verus-proved elsewhere
(uart_tx, kstack::boot_stack_top, percpu_id); syscall entry asm is audited
by the host tests in hal/src/syscall.rs.

Self-test: `--selftest` mutates each contract and requires a FAIL.
"""
import re, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILES = {
    "crates/hal/src/lib.rs": {
        'asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags))',
        'asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags))',
        'asm!("hlt", options(nomem, nostack, preserves_flags))',
    },
    "crates/hal/src/kstack.rs": {
        'asm!("mov rsp, {top}", "xor ebp, ebp", "call {f}", "ud2", top = in(reg) top, f = in(reg) f, in("rdi") arg, options(noreturn),)',
    },
    "crates/hal/src/percpu.rs": {
        'core::arch::asm!("rdtscp", out("eax") _, out("edx") _, out("ecx") aux, options(nomem, nostack, preserves_flags))',
        'core::arch::asm!("wrmsr", in("ecx") crate::percpu_id::TSC_AUX_MSR, in("eax") eax, in("edx") edx, options(nomem, nostack, preserves_flags))',
    },
}
# lib.rs port I/O: COM1 = 0x3F8, offsets 0..=7; debug exit 0xF4.
PORT_RE = re.compile(r"\b(outb|inb)\(([^,)]+)")


def asm_blocks(src):
    out, i = [], 0
    while (j := src.find("asm!(", i)) >= 0:
        k = j - len("core::arch::") if src[max(0, j - 12):j] == "core::arch::" else j
        depth, p = 0, j + 4
        while True:
            c = src[p]
            depth += c == "("
            depth -= c == ")"
            p += 1
            if depth == 0:
                break
        out.append(re.sub(r"\s+", " ", re.sub(r"\(\s+", "(", src[k:p])).replace(", )", ",)"))
        i = p
    return out


def check(srcs):
    errs = []
    for f, allowed in FILES.items():
        blocks = asm_blocks(srcs[f])
        for b in allowed:
            if blocks.count(b) != 1:
                errs.append(f"{f}: expected exactly one occurrence: {b}")
        for b in blocks:
            if b not in allowed:
                errs.append(f"{f}: asm block not in contract: {b}")
    lib = srcs["crates/hal/src/lib.rs"]
    if "const COM1: u16 = 0x3F8;" not in lib or "const QEMU_DEBUG_EXIT: u16 = 0xF4;" not in lib:
        errs.append("lib.rs: COM1/QEMU_DEBUG_EXIT constants changed")
    for fn, port in PORT_RE.findall(lib):
        port = port.strip()
        if port in ("port: u16", "COM1", "QEMU_DEBUG_EXIT"):
            continue
        m = re.fullmatch(r"COM1 \+ (\d)", port)
        if not m or int(m.group(1)) > 7:
            errs.append(f"lib.rs: {fn} to non-16550 port `{port}`")
    return errs


def load():
    return {f: (ROOT / f).read_text() for f in FILES}


def main():
    srcs = load()
    errs = check(srcs)
    for e in errs:
        print("[asm-contract] FAIL", e, file=sys.stderr)
    if errs:
        return 1
    n = sum(len(asm_blocks(s)) for s in srcs.values())
    print(f"[asm-contract] PASS {n} asm blocks match the contract")
    if "--selftest" in sys.argv:
        halt = 'asm!("hlt", options(nomem, nostack, preserves_flags));'
        muts = [
            ("crates/hal/src/lib.rs", halt, ""),
            ("crates/hal/src/lib.rs", halt, halt + halt),
            ("crates/hal/src/lib.rs", "options(nomem, nostack, preserves_flags));\n        }\n    }\n\n    #[inline]\n    unsafe fn inb", "options(nostack, preserves_flags));\n        }\n    }\n\n    #[inline]\n    unsafe fn inb"),
            ("crates/hal/src/lib.rs", "outb(COM1 + 4, 0x0B)", "outb(COM1 + 9, 0x0B)"),
            ("crates/hal/src/kstack.rs", '"xor ebp, ebp",', '"xor ebp, ebp", "push rax",'),
            ("crates/hal/src/percpu.rs", 'in("edx") edx,', 'in("edx") 1u32,'),
        ]
        for f, o, n2 in muts:
            m = dict(srcs)
            if m[f].count(o) != 1:
                print(f"[asm-contract] FAIL selftest: mutant anchor missing in {f}: {o[:40]!r}", file=sys.stderr)
                return 1
            m[f] = m[f].replace(o, n2)
            if not check(m):
                print(f"[asm-contract] FAIL selftest: mutant survived in {f}", file=sys.stderr)
                return 1
        print(f"[asm-contract] selftest: {len(muts)}/{len(muts)} mutants killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
