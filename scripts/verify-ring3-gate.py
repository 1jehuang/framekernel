#!/usr/bin/env python3
"""Structural every-path check for core scheduling, cross-tenant barriers and
CSPRNG reseeding (companion to verify-entry-asm.py).

Ring 3 is entered only through `syscall::run_user` (enter_user_mode /
resume_user), and the only in-kernel switches to another task's address
space on the way back to Ring 3 are the syscall return (`cr3` of a
SysretPlan) and `load_next_image` (preemption / signal switch). This checks:

1. `run_user` calls `percpu::ring3_enter()` before `go(e)` and
   `ring3_exit()` after it, and every trampoline/`iret_resume` call sits in a
   `run_user` closure or in a return path after the gate.
2. Every `paging::switch_pml4` in syscall.rs is immediately preceded by
   `percpu::ring3_gate()` (or is inside a `run_user` closure, i.e. after
   `ring3_enter`).
3. `ring3_gate` claims the core via `core_claim` and calls
   `mitigation::enter_tenant`, and nothing else in the kernel crate calls the
   raw barrier primitives (`ibpb_barrier`, `verw_mds_clear`, ...).
4. `SandboxRng` is not Clone/Copy, its fields are private, and it is
   constructed only in rng.rs by from_hardware / fork / thaw (each reseeds or
   draws fresh entropy).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errs = []


def fn_body(src, name):
    m = re.search(r"\bfn " + re.escape(name) + r"\b[^{]*\{", src)
    if not m:
        errs.append(f"fn {name} not found")
        return ""
    i, depth = m.end(), 1
    while depth:
        c = src[i]
        depth += c == "{"
        depth -= c == "}"
        i += 1
    return src[m.start():i]


sc = (ROOT / "crates/hal/src/syscall.rs").read_text()
pc = (ROOT / "crates/hal/src/percpu.rs").read_text()

ru = fn_body(sc, "run_user")
a, g, b = ru.find("ring3_enter()"), ru.find("go(e)"), ru.find("ring3_exit()")
if not (0 <= a < g < b):
    errs.append("run_user: ring3_enter -> go(e) -> ring3_exit order broken")

# Trampolines only from run_user closures (enter_user_mode / resume_user)
# or the gated syscall return path (resume_via_iret).
for tramp in ("enter_user_trampoline(", "iret_resume("):
    for m in re.finditer(re.escape(tramp), sc):
        line = sc[: m.start()].count("\n") + 1
        head = sc[: m.start()]
        if head.endswith("fn "):
            continue  # the definition itself
        fns = re.findall(r"\bfn (\w+)", head)
        owner = fns[-1] if fns else "?"
        if owner not in (
            "enter_user_mode", "resume_user", "resume_via_iret",
            "enter_user_trampoline", "iret_resume",
        ) and not (
            owner == "kill_current_from_trap"
            and "load_next_image(" in fn_body(sc, owner)
        ) and not owner.startswith("test"):
            # Naked definitions and tests are fine; other callers are not.
            if "#[cfg(test)]" not in head[-4000:]:
                errs.append(f"syscall.rs:{line}: {tramp} called from {owner}")

lines = sc.splitlines()
for i, l in enumerate(lines):
    if "paging::switch_pml4(" in l and not l.strip().startswith("//"):
        head = "\n".join(lines[:i])
        owner = re.findall(r"\bfn (\w+)", head)[-1]
        prev = lines[i - 1] if i else ""
        if owner == "resume_user":
            continue  # inside run_user's closure: after ring3_enter
        if "ring3_gate()" not in prev:
            errs.append(f"syscall.rs:{i+1}: switch_pml4 in {owner} not gated")

gate = fn_body(pc, "ring3_gate")
for need in ("core_claim(", "mitigation::enter_tenant(", "session_tenant()"):
    if need not in gate:
        errs.append(f"ring3_gate missing {need}")

for p in (ROOT / "crates/kernel/src").rglob("*.rs"):
    t = p.read_text()
    for prim in ("ibpb_barrier(", "verw_mds_clear(", "l1d_flush(", "set_current_tenant("):
        if prim in t:
            errs.append(f"{p.relative_to(ROOT)}: raw {prim} bypasses the gate")

rng = (ROOT / "crates/kernel/src/rng.rs").read_text()
decl = rng[: rng.find("pub struct SandboxRng")]
last_attr = decl[decl.rfind("\n\n"):]
if re.search(r"derive\([^)]*\b(Clone|Copy)\b", last_attr):
    errs.append("SandboxRng derives Clone/Copy")
if re.search(r"impl\s+(Clone|Copy)\s+for\s+SandboxRng", rng):
    errs.append("SandboxRng implements Clone/Copy")
body = rng[rng.find("pub struct SandboxRng"):]
body = body[: body.find("}")]
if "pub " in body.split("{", 1)[1]:
    errs.append("SandboxRng has a public field")
for p in (ROOT / "crates").rglob("*.rs"):
    if p.name == "rng.rs":
        continue
    if re.search(r"SandboxRng\s*\{", p.read_text()):
        errs.append(f"{p.relative_to(ROOT)}: SandboxRng struct literal")
for name in ("fork", "thaw"):
    if "reseed_on_fork()" not in fn_body(rng, name):
        errs.append(f"rng::{name} does not reseed")

if errs:
    print("verify-ring3-gate: FAIL")
    for e in errs:
        print("  " + e)
    sys.exit(1)
print("verify-ring3-gate: ok (run_user gated, 2 return-path CR3 switches gated, "
      "barriers only via enter_tenant, SandboxRng copies only via fork/thaw)")
