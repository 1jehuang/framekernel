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


# ---------------------------------------------------------------------------
# Production scheduler switch path (Ring 3 preemption / signal redirect):
#   trap stub pushes GPRs -> PreemptFrame; preempt_user / user_trap call
#   capture_user_image(frame) -> UserRegs (handed to the kernel scheduler hook);
#   the hook returns `next`; load_next_image(frame, next) rewrites the frame;
#   iret_resume / the stub pops it and iretq's.
# Checks (source of the exact functions the image runs, plus the binary):
#   S1 capture is a bijection of the 15 GPRs + RIP/RFLAGS/RSP into UserRegs
#      with the iretq convention (rcx=RIP, r11=RFLAGS, user_rcx/user_r11 = live
#      RCX/R11, iret=true);
#   S2 load_next_image o capture = identity on every resumed GPR and on
#      RIP/RSP, RFLAGS only through sanitize (checked_return_state), so a task
#      switched out and back in resumes bit-identically; for a sysret-style
#      image (iret=false) RCX/R11 hold RIP/RFLAGS as `sysretq` would leave them;
#   S3 the switch is gated: load_next_image takes ring3_gate() before the user
#      CR3 load, FS/GS and register writes, and admits the image via
#      checked_return_state first;
#   S4 binary iret_resume pops exactly SyscallFrame's fields in layout order
#      into the same-named registers, copies sizeof(PreemptFrame) bytes, and
#      ends in iretq (RIP, CS, RFLAGS, RSP, SS follow `g` in PreemptFrame).

SYS_RS = os.path.join(ROOT, "crates/hal/src/syscall.rs")
GPRS = ["r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "rcx", "r9", "r8", "r10",
        "rdx", "rsi", "rdi", "rax"]


def fn_body(src, name):
    i = src.find(f"fn {name}(")
    need(i >= 0, f"fn {name} not found")
    j = src.find("{", src.find(")", i))
    # skip a return-type brace-free signature; find the body's opening brace
    depth, k = 0, j
    while True:
        c = src[k]
        depth += c == "{"
        depth -= c == "}"
        k += 1
        if depth == 0:
            return src[j:k]


def struct_fields(src, name):
    m = re.search(r"struct " + name + r" \{(.*?)\n\}", src, re.S)
    need(m, f"struct {name}")
    return re.findall(r"pub(?:\(crate\))? (\w+): ", m.group(1))


def literal(body, ty):
    m = re.search(ty + r" \{(.*?)\n\s*\}", body, re.S)
    need(m, f"{ty} literal")
    out = {}
    for line in m.group(1).split("\n"):
        line = re.sub(r"//.*", "", line).strip().rstrip(",")
        if not line:
            continue
        mm = re.fullmatch(r"(\w+)(?::\s*(.*))?", line)
        if mm:
            out[mm[1]] = (mm[2] or mm[1]).strip()
    return out


def sched_switch(src):
    pf = struct_fields(src, "PreemptFrame")
    need(pf == ["g", "rip", "cs", "rflags", "rsp", "ss"], f"PreemptFrame layout {pf}")
    sf = struct_fields(src, "SyscallFrame")
    need(sf == GPRS, f"SyscallFrame layout {sf}")
    # frame0: symbolic interrupted image
    f0 = {f"g.{r}": f"F_{r}" for r in GPRS}
    f0.update({f"frame.{k}": f"F_{k}" for k in ["rip", "rflags", "rsp"]})
    for r in GPRS:
        f0[f"frame.g.{r}"] = f"F_{r}"
    cap_body = fn_body(src, "capture_user_image")
    need(re.search(r"let g = frame\.g;", cap_body), "capture: g is not frame.g")
    cap = literal(cap_body, "UserRegs")
    ur = {}
    for k, e in cap.items():
        if e in f0:
            ur[k] = f0[e]
        elif e == "true":
            ur[k] = True
        elif e == "false":
            ur[k] = False
    # S1
    want = {r: f"F_{r}" for r in GPRS if r not in ("rcx", "r11")}
    want.update(rcx="F_rip", r11="F_rflags", rsp="F_rsp", user_rcx="F_rcx",
                user_r11="F_r11", iret=True)
    for k, v in want.items():
        need(ur.get(k) == v, f"S1 capture: UserRegs.{k} = {cap.get(k)!r}, want {v}")
    # S2/S3
    ld = fn_body(src, "load_next_image")
    order = [ld.find(s) for s in ("checked_return_state(", "ring3_gate()", "switch_pml4(",
                                  "IA32_FS_BASE", "frame.g =")]
    need(all(o >= 0 for o in order), f"S3 load_next_image missing a step {order}")
    need(order == sorted(order), "S3 load_next_image: admit -> gate -> CR3 -> FS -> regs order broken")
    m = re.search(r"checked_return_state\(next\.(\w+), next\.(\w+), next\.(\w+), next\.(\w+)\)", ld)
    need(m and m.groups() == ("rcx", "r11", "rsp", "fs_base"), "S3 checked_return_state args")
    m = re.search(r"let \(rcx, r11\) = if next\.iret \{\s*\(next\.(\w+), next\.(\w+)\)\s*\} "
                  r"else \{\s*\(ret\.(\w+), ret\.(\w+)\)\s*\};", ld)
    need(m, "S2 rcx/r11 selection not found")
    sel = m.groups()

    def ret(f, nx):
        return {"rip": nx.get("rcx"), "rflags": ("san", nx.get("r11")), "rsp": nx.get("rsp")}.get(f)

    for iret in (True, False):
        nx = dict(ur)
        nx["iret"] = iret
        env = {"rcx": nx.get(sel[0]) if iret else ret(sel[2], nx),
               "r11": nx.get(sel[1]) if iret else ret(sel[3], nx)}
        lit = literal(ld, "frame.g = SyscallFrame")
        need(sorted(lit) == sorted(GPRS), f"S2 frame.g literal fields {sorted(lit)}")
        g = {}
        for k, e in lit.items():
            if e in env:
                g[k] = env[e]
            elif e.startswith("next."):
                g[k] = nx.get(e[5:])
            else:
                g[k] = f"?{e}"
        top = {}
        for k in ("rip", "rflags", "rsp"):
            mm = re.search(r"frame\." + k + r" = ret\.(\w+);", ld)
            need(mm, f"S2 frame.{k} not written from ret")
            top[k] = ret(mm[1], nx)
        need(top == {"rip": "F_rip", "rflags": ("san", "F_rflags"), "rsp": "F_rsp"},
             f"S2 iret={iret}: resumed RIP/RFLAGS/RSP {top}")
        for r in GPRS:
            exp = f"F_{r}"
            if not iret and r == "rcx":
                exp = "F_rip"
            if not iret and r == "r11":
                exp = ("san", "F_rflags")
            need(g[r] == exp, f"S2 iret={iret}: resumed {r} = {g[r]!r}, want {exp!r}")
    return len(cap)


def iret_resume_pops(efi, pdb):
    pub = subprocess.run(["llvm-pdbutil", "dump", "--publics", pdb], capture_output=True,
                         text=True, check=True).stdout
    m = re.search(r"`(\w*11iret_resume\w*)`\s*\n\s*flags = [^,]*, addr = (\d+):(\d+)", pub)
    need(m, "iret_resume not in PDB publics")
    hdr = subprocess.run(["objdump", "-h", efi], capture_output=True, text=True, check=True).stdout
    secs = {int(i) + 1: int(v, 16) for i, _n, v in
            re.findall(r"^\s*(\d+) (\S+)\s+[0-9a-f]+\s+([0-9a-f]+)", hdr, re.M)}
    va = secs[int(m.group(2))] + int(m.group(3))
    dis = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
                          f"--start-address={va}", f"--stop-address={va + 160}", efi],
                         capture_output=True, text=True, check=True).stdout
    out = []
    for line in dis.splitlines():
        mm = re.match(r"\s*[0-9a-f]+:\s+(.*)$", line)
        if mm:
            t = re.sub(r"\s+", " ", mm.group(1).strip())
            out.append(t)
            if t == "iretq":
                break
    return out


def check_pops(ins):
    need(ins and ins[-1] == "iretq" and ins.count("iretq") == 1, "S4 iret_resume does not end in iretq")
    need("mov ecx,0x14" in ins and re.sub(r"[ed]s:", "", "rep movs QWORD PTR [rdi],QWORD PTR [rsi]") in [re.sub(r"[ed]s:", "", t) for t in ins],
         "S4 frame copy is not 20 qwords (sizeof PreemptFrame)")
    need("cld" in ins and ins.index("cld") < ins.index("mov ecx,0x14") + 2, "S4 copy without cld")
    dst = [t.split(",")[1] for t in ins if t.startswith("lea rdi,") or t.startswith("lea rsp,")]
    need(len(dst) == 2 and dst[0] == dst[1], f"S4 pops do not read the copied frame {dst}")
    pops = [t.split()[1] for t in ins if t.startswith("pop ")]
    need(pops == GPRS, f"S4 pops {pops} != SyscallFrame order {GPRS}")
    k = max(i for i, t in enumerate(ins) if t.startswith("pop "))
    need(ins[k + 1] == "iretq", "S4 instructions between last pop and iretq")
    return len(pops)


def sched_mutants(src, ins):
    def s(a, b, fn=None):
        body = fn_body(src, fn) if fn else src
        need(a in body, f"mutant anchor {a!r}")
        return src.replace(body, body.replace(a, b, 1), 1)
    yield "capture swaps rsi/rdi", s("rsi: g.rsi,", "rsi: g.rdi,"), ins
    yield "capture rip from rcx", s("rcx: frame.rip,", "rcx: g.rcx,"), ins
    yield "capture drops iret", s("iret: true,", "iret: false,"), ins
    yield "load r12 from r13", s("r12: next.r12,", "r12: next.r13,", "load_next_image"), ins
    yield "load ignores iret", s("(next.user_rcx, next.user_r11)", "(ret.rip, ret.rflags)", "load_next_image"), ins
    yield "load rsp from rip", s("frame.rsp = ret.rsp;", "frame.rsp = ret.rip;"), ins
    yield "gate after regs", s("let gate = crate::percpu::ring3_gate();", "").replace(
        "        frame.rip = ret.rip;", "        let gate = crate::percpu::ring3_gate();\n        frame.rip = ret.rip;", 1), ins
    sw = list(ins)
    a = [i for i, t in enumerate(sw) if t.startswith("pop ")]
    sw[a[5]], sw[a[6]] = sw[a[6]], sw[a[5]]
    yield "binary pops swapped", src, sw
    yield "binary short copy", src, [t.replace("mov ecx,0x14", "mov ecx,0x13") for t in ins]
    yield "binary pops from uncopied area", src, [t.replace("lea rsp,[rax+0x40]", "lea rsp,[rax+0x48]") for t in ins]


def main():
    av = [a for a in sys.argv[1:] if not a.startswith("--")]
    efi = av[0] if av else os.path.join(REL, "boot-uefi.efi")
    pdb = av[1] if len(av) > 1 else os.path.join(os.path.dirname(efi), "boot_uefi.pdb")
    offs = layout()
    b = binary_insns(efi, pdb)
    sys_src = open(SYS_RS).read()
    try:
        n = check(b, offs)
        nf = sched_switch(sys_src)
        ri = iret_resume_pops(efi, pdb)
        npop = check_pops(ri)
    except Fail as e:
        print(f"verify-context-asm: FAIL {e}")
        sys.exit(1)
    if "--selftest" in sys.argv:
        bad = 0
        for name, src_m, ins_m in sched_mutants(sys_src, ri):
            try:
                sched_switch(src_m)
                check_pops(ins_m)
                print(f"  SURVIVED {name}")
                bad += 1
            except Fail as e:
                print(f"  killed   {name}: {e}")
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
    print(f"verify-context-asm: OK scheduler switch path: capture_user_image ({nf} fields) then "
          f"load_next_image resumes every GPR/RIP/RSP identically (RFLAGS sanitized), gated before "
          f"CR3/MSR/register writes; iret_resume pops {npop} GPRs in SyscallFrame order then iretq")


if __name__ == "__main__":
    main()
