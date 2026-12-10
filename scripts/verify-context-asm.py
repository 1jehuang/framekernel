#!/usr/bin/env python3
"""Translation validation of hal::context::switch_context_raw in the built image.

Contract (SysV, rdi = old, rsi = new, CpuContext layout read from context.rs):
  * every callee-saved register (rsp, rbp, rbx, r12..r15) is stored to
    [rdi + offset_of(field)] before RSP changes, and reloaded from
    [rsi + offset_of(field)] afterwards; nothing else is read or written;
  * the stub touches no GS/FS state, flags, CR registers, MSRs or XSAVE state
    and ends in a single `ret` (which pops the saved/prepared return slot);
  * the binary instruction sequence equals the naked_asm! source.
Symbolic execution over the 15 instructions: registers start as old_<r>,
memory [rdi+o] / [rsi+o] as new_<field>; at `ret`, each callee-saved register
must equal new_<field> and each old slot must hold old_<r>.

usage: scripts/verify-context-asm.py [--selftest] [EFI [PDB]]
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target/verify-entry-asm/x86_64-unknown-uefi/release")
SRC = open(os.path.join(ROOT, "crates/hal/src/context.rs")).read()
SAVED = ["rsp", "rbp", "rbx", "r12", "r13", "r14", "r15"]


class Fail(Exception):
    pass


def need(c, m):
    if not c:
        raise Fail(m)


def layout():
    body = re.search(r"struct CpuContext \{(.*?)\}", SRC, re.S).group(1)
    fields = re.findall(r"(\w+): u64", body)
    need(sorted(fields) == sorted(SAVED), f"CpuContext fields {fields}")
    offs = {f: 8 * i for i, f in enumerate(fields)}
    for f, o in offs.items():
        need(f"offset_of!(CpuContext, {f}) == {o}" in SRC, f"no const assert for {f}@{o}")
    return offs


def source_insns():
    m = re.search(r"fn switch_context_raw.*?naked_asm!\((.*?)\);", SRC, re.S)
    return [re.sub(r"\s+", " ", s) for s in re.findall(r'"([^"]*)"', m.group(1))]


def binary_insns(efi, pdb):
    pub = subprocess.run(["llvm-pdbutil", "dump", "--publics", pdb], capture_output=True,
                         text=True, check=True).stdout
    m = re.search(r"`(\w*7context18switch_context_raw)`\s*\n\s*flags = [^,]*, addr = (\d+):(\d+)", pub)
    need(m, "switch_context_raw not in PDB publics")
    hdr = subprocess.run(["objdump", "-h", efi], capture_output=True, text=True, check=True).stdout
    secs = {int(i) + 1: int(v, 16) for i, _n, v in
            re.findall(r"^\s*(\d+) (\S+)\s+[0-9a-f]+\s+([0-9a-f]+)", hdr, re.M)}
    va = secs[int(m.group(2))] + int(m.group(3))
    dis = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
                          f"--start-address={va}", f"--stop-address={va + 128}", efi],
                         capture_output=True, text=True, check=True).stdout
    out = []
    for line in dis.splitlines():
        mm = re.match(r"\s*[0-9a-f]+:\s+(.*)$", line)
        if mm:
            t = re.sub(r"\s+", " ", mm.group(1).strip())
            out.append(t)
            if t == "ret":
                break
    return out


def norm(t):
    """Binary `mov QWORD PTR [rdi+0x8],rbp` -> source form `mov [rdi + 0x08], rbp`."""
    t = t.replace("QWORD PTR ", "")
    t = re.sub(r"\s*([\]+,])\s*", r"\1", t).replace("[ ", "[")
    t = re.sub(r"\[(\w+)\]", r"[\1+0x0]", t)
    m = re.fullmatch(r"(\w+) (.*)", t)
    if not m:
        return t
    ops = [o.strip() for o in m.group(2).split(",")]
    ops = [re.sub(r"\[(\w+)\+(0x[0-9a-f]+)\]", lambda g: f"[{g[1]}+{int(g[2], 16)}]", o) for o in ops]
    return f"{m.group(1)} {','.join(ops)}"


def check(binsn, offs, against_source=True):
    src = source_insns()
    need(not against_source or [norm(x) for x in binsn] == [norm(x) for x in src],
         f"binary {binsn} differs from naked_asm! source {src}")
    reg = {r: f"old_{r}" for r in SAVED + ["rdi", "rsi"]}
    mem = {("new", o): f"new_{f}" for f, o in offs.items()}
    old_written = {}
    for t in binsn:
        n = norm(t)
        if n == "ret":
            break
        m = re.fullmatch(r"mov \[(rdi|rsi)\+(\d+)\],(\w+)", n)
        if m:
            need(m[1] == "rdi", f"store through {m[1]}: {t}")
            need(reg["rsp"] == "old_rsp", f"old context stored after RSP switch: {t}")
            old_written[int(m[2])] = reg[m[3]]
            continue
        m = re.fullmatch(r"mov (\w+),\[(rdi|rsi)\+(\d+)\]", n)
        need(m, f"instruction outside the switch contract: {t}")
        need(m[2] == "rsi", f"load through {m[2]}: {t}")
        need(m[1] in SAVED, f"load into non-callee-saved {m[1]}: {t}")
        reg[m[1]] = mem.get(("new", int(m[3])), f"junk@{m[3]}")
    need(binsn and binsn[-1] == "ret" and binsn.count("ret") == 1, "stub does not end in a single ret")
    for f, o in offs.items():
        need(old_written.get(o) == f"old_{f}", f"old.{f} = {old_written.get(o)!r}")
        need(reg[f] == f"new_{f}", f"{f} at ret = {reg[f]!r}, not new.{f}")
    need(len(old_written) == len(offs), "extra stores")
    return len(binsn)


def mutants(b):
    def sub(i, new):
        m = list(b)
        m[i] = new
        return m
    yield "swap stored regs", sub(1, b[1].replace("rbp", "rbx"))
    yield "wrong load offset", sub(8, b[8].replace("0x8", "0x10"))
    yield "store after switch", b[1:7] + [b[7], b[0]] + b[8:]
    yield "swapgs added", b[:-1] + ["swapgs", "ret"]
    yield "popf added", b[:-1] + ["popf", "ret"]
    yield "dropped r15 restore", b[:13] + b[14:]


def main():
    av = [a for a in sys.argv[1:] if not a.startswith("--")]
    efi = av[0] if av else os.path.join(REL, "boot-uefi.efi")
    pdb = av[1] if len(av) > 1 else os.path.join(os.path.dirname(efi), "boot_uefi.pdb")
    offs = layout()
    b = binary_insns(efi, pdb)
    try:
        n = check(b, offs)
    except Fail as e:
        print(f"verify-context-asm: FAIL {e}")
        sys.exit(1)
    if "--selftest" in sys.argv:
        bad = 0
        for name, m in mutants(b):
            try:
                check(m, offs, against_source=False)  # semantic kills only
                print(f"  SURVIVED {name}")
                bad += 1
            except Fail as e:
                print(f"  killed   {name}: {e}")
        print(f"verify-context-asm selftest: {bad} surviving mutant(s)")
        sys.exit(1 if bad else 0)
    print(f"verify-context-asm: OK switch_context_raw ({n} insns) saves/restores "
          f"{len(offs)} callee-saved regs at CpuContext offsets, no GS/flags/CR/MSR effect [{efi}]")


if __name__ == "__main__":
    main()
