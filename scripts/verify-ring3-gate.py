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
a, g, b = ru.find("= crate::percpu::ring3_enter()"), ru.find("go(e, gate)"), ru.find("ring3_exit()")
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
            "enter_user_trampoline", "iret_resume", "iret_to_user",
        ) and not (
            owner == "kill_current_from_trap"
            and "load_next_image(" in fn_body(sc, owner)
        ) and not owner.startswith("test"):
            # Naked definitions and tests are fine; other callers are not.
            if "#[cfg(test)]" not in head[-4000:]:
                errs.append(f"syscall.rs:{line}: {tramp} called from {owner}")

lines = sc.splitlines()
for i, l in enumerate(lines):
    # User roots are loaded only via `Gated::switch_pml4` (a token only
    # ring3_gate constructs), so rustc checks the gate is on each path.
    if "paging::switch_pml4(" in l and not l.strip().startswith("//"):
        errs.append(f"syscall.rs:{i+1}: raw paging::switch_pml4 (use Gated::switch_pml4)")
    if "iret_resume(" in l and "fn iret_resume" not in l and not l.strip().startswith("//"):
        owner = re.findall(r"\bfn (\w+)", "\n".join(lines[:i]))[-1]
        if owner != "iret_to_user" and not owner.startswith("test"):
            errs.append(f"syscall.rs:{i+1}: iret_resume outside iret_to_user ({owner})")

gd = pc[pc.find("pub struct Gated"):]
gd = gd[: gd.find("}")]
if "pub " in gd.split("{", 1)[1]:
    errs.append("percpu::Gated has a public field")
pre = pc[: pc.find("pub struct Gated")]
if re.search(r"derive\([^)]*\b(Clone|Copy)\b", pre[pre.rfind("\n\n"):]) or re.search(
    r"impl\s+(Clone|Copy)\s+for\s+Gated", pc
):
    errs.append("percpu::Gated is Clone/Copy")
pc_code = "\n".join(l for l in pc.splitlines() if not l.strip().startswith("//"))
if len(re.findall(r"Gated\s*\{\s*tenant", pc_code)) != 2:  # decl + gate_for
    errs.append("percpu::Gated constructed outside gate_for")
gf = fn_body(pc, "gate_for")
# Token minted only after the proved state machine reached Ready (Verus
# `coresched::gate_fenced`/`gate_ready`), from the state's own tenant.
if "Gated { tenant: g.want }" not in gf or not re.search(
    r"gate_fenced\(g\);\s*assert!\(gate_ready\(g\)[^;]*;\s*Gated \{ tenant: g\.want \}", gf
):
    errs.append("gate_for does not mint the token after the proved fence step")

# No public constructor other than the gate: every fn returning `Gated` is
# one of the known gate entry points, and each of them reaches gate_for.
for name in re.findall(r"fn\s+(\w+)\s*\([^)]*\)\s*->\s*Gated\b", pc_code):
    if name not in ("gate_for", "ring3_gate", "ring3_resume", "ring3_enter"):
        errs.append(f"percpu::{name} returns Gated (unvetted constructor)")
    elif name != "gate_for" and not re.search(r"\b(gate_for|ring3_gate)\(", fn_body(pc, name)):
        errs.append(f"percpu::{name} returns Gated without passing the gate")
# The compile_fail doc-tests pinning unforgeability must stay present.
for code in ("compile_fail,E0451", "compile_fail,E0599", "compile_fail,E0061"):
    if code not in pc:
        errs.append(f"percpu::Gated lost its {code} doc-test")

gate = fn_body(pc, "gate_for") + fn_body(pc, "ring3_gate") + fn_body(pc, "word_step")
for need in ("word_step(", "gate_word_step(", "mitigation::enter_tenant(", "gate_tenant(cpu)"):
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

# Distinct first getrandom outputs cannot rule out a lazy reseed *in*
# getrandom. Also pin the live snapshot constructor-to-publication path.
tasks = (ROOT / "crates/kernel/src/linux_abi/tasks.rs").read_text()
live = (ROOT / "crates/kernel/src/linux_abi/tasks/live_snapshot.rs").read_text()
for src, name, steps in (
    (tasks, "spawn_child_context_with", ("child.rng.reseed_on_fork();", "Ok(child)")),
    (live, "capture", ("spawn_child_context_with(p,",)),
    (live, "capture_for_thaw", ("let mut child = capture(src,",)),
    (live, "thaw", ("let mut child = capture_for_thaw(src,", "tree.push((child, regs))", "finish_thaw(")),
    (live, "finish_thaw", ("s.parked.insert(pid,", "s.rq.enqueue((pid,")),
):
    code = re.sub(r"//[^\n]*", "", fn_body(src, name))
    pos = 0
    for step in steps:
        at = code.find(step, pos)
        if at < 0:
            errs.append(f"{name}: snapshot reseed/publication path missing {step}")
            break
        pos = at + len(step)

# 5. Kernel handlers switch CR3 raw (tasks.rs scheduler, fork, exec,
# teardown, shm zap); a plain (ungated) return must resume on the entry
# root. handle_syscall / handle_page_fault sample CR3 first and apply the
# Verus-proved ring3_root::fix_root after the handler, before returning.
la = (ROOT / "crates/kernel/src/linux_abi.rs").read_text()
for name, call, fix in (
    ("handle_syscall", "tasks::exit_process(status)", "fix_root(entry_root, paging::active_pml4(), gated)"),
    ("handle_page_fault", "handle_page_fault_inner(cr2, err)", "fix_root(entry_root, paging::active_pml4(), false)"),
):
    body = fn_body(la, name)
    e = body.find("let entry_root = paging::active_pml4();")
    c = body.find(call)
    f = body.find("ring3_root::" + fix)
    if not (0 <= e < c < f):
        errs.append(f"{name}: entry root not restored via ring3_root::fix_root after the handler")
hs = (ROOT / "crates/hal/src/syscall.rs").read_text()
pu = fn_body(hs, "preempt_user")
e = pu.find("let entry_root = crate::paging::active_pml4();")
h = pu.find("hook(&cur)")
if not (0 <= e < h) or pu.count("restore_entry_root(entry_root);") != 2:
    errs.append("preempt_user: ungated returns after the preempt hook do not restore the entry root")
if "crate::ring3_root::fix_root(entry_root, crate::paging::active_pml4(), false)" not in fn_body(hs, "restore_entry_root"):
    errs.append("restore_entry_root: not the Verus-proved ring3_root::fix_root")
if "SyscallAction::SwitchTask { .. } | SyscallAction::Exit(_)" not in fn_body(la, "handle_syscall"):
    errs.append("handle_syscall: gated set must be exactly SwitchTask/Exit")

if errs:
    print("verify-ring3-gate: FAIL")
    for e in errs:
        print("  " + e)
    sys.exit(1)
print("verify-ring3-gate: ok (run_user gated, user CR3 loads only via Gated token, "
      "barriers only via enter_tenant, SandboxRng copies only via fork/thaw)")
