#!/usr/bin/env python3
"""Stack-frame gate on the *built* UEFI kernel image (syscall path).

Every syscall enters on a fresh ENTRY_STACK_BYTES slice of this CPU's guarded
syscall stack (crates/hal/src/syscall.rs). c29ccef3 grew syscall-path frames
(exit_process / switch_out_body / ap_dispatch) past that slice and the guard
page turned it into a #DF; nothing caught it before QEMU. This gate measures
the frames that actually got compiled:

  1. Function bounds and names come from the PDB (S_GPROC32/S_LPROC32).
  2. Each frame = 8 (return address) + 8 per prologue `push` + `sub rsp,imm`
     (or the `mov eax,N; call __chkstk; sub rsp,rax` probe form).
  3. Edges = direct `call`/tail `jmp` into another proc's entry. The indirect
     handler call in `hal::syscall::x86_64::dispatch_syscall` is resolved to
     every `enter_user_mode` handler (DECLARED_INDIRECT); other indirect calls
     are counted and reported, not followed.
  4. Worst-case chain = deepest acyclic path from ROOT (recursion edges are
     cut and reported). Fails if it exceeds the slice minus SLACK, or if a
     WATCH function's own frame exceeds its cap.

`--selftest` re-runs the analysis on mutants (one WATCH frame inflated, the
chain inflated past the slice, the indirect edge dropped so the watched fns
disappear) and requires each verdict to flip as expected.

Run on the debug image (run-qemu.sh) and the release image (RELEASE=1; the
release profile keeps line tables so the PDB has per-function records).

usage: scripts/check-stack-frames.py [--selftest] [EFI [PDB]]
"""
import os, re, subprocess, sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DBG = os.path.join(ROOT_DIR, "target/x86_64-unknown-uefi/debug")
TEXT_VMA = 0x140001000  # section 1 (.text); checked against objdump -h
SLACK = 8 * 1024  # interrupt/exception frames + asm entry stub pushes
ROOT = "hal::syscall::x86_64::dispatch_syscall"
AP_ROOT = "hal::smp::imp::ap_entry64"  # AP boot stack (smp.rs AP_STACK_PAGES)
# The AP idle hook call lives in percpu::ap_idle_step (debug) or, once that is
# inlined (release), in ap_entry64 itself; whichever exists gets the edge.
AP_HOOK_CALLERS = ("hal::percpu::ap_idle_step", AP_ROOT)
DECLARED_INDIRECT = {ROOT: ["kernel::linux_abi::handle_syscall"],
                     **{c: ["kernel::linux_abi::tasks::ap_dispatch"] for c in AP_HOOK_CALLERS}}
# Per-function own-frame caps (bytes): a blowup in these caused the #DF.
# Every chain *through* a watched fn must also fit its root's stack budget.
WATCH = {
    # c29ccef3 (the #DF) had exit_process 21568 B, ap_dispatch 16000 B and an
    # AP chain of 61872 B > 57344 B; the reverted tree is 16832/11328/52464.
    "kernel::linux_abi::tasks::exit_process": (ROOT, 20 * 1024),
    "kernel::linux_abi::tasks::switch_out_body": (ROOT, 14 * 1024),
    "kernel::linux_abi::tasks::ap_dispatch": (AP_ROOT, 14 * 1024),
}
# Panic is fatal on this kernel either way (exit_qemu / halt); its formatting
# subtree is not a syscall-path budget item, so calls into it are leaves.
PANIC_PREFIXES = ("core::panicking::", "boot_uefi::boot::panic", "core::result::unwrap_failed",
                  "core::option::unwrap_failed", "core::option::expect_failed")


def _const(path, name):
    src = open(os.path.join(ROOT_DIR, path)).read()
    m = re.search(r"const %s: u(?:size|64) = ([0-9_ *]+);" % name, src)
    if not m:  # `if cfg!(debug_assertions) { DEBUG } else { RELEASE }`: gate reads the debug image
        m = re.search(r"const %s: u(?:size|64) = if cfg!\(debug_assertions\) \{\s*([0-9_ *]+?)\s*\}" % name, src)
    if not m:
        raise SystemExit(f"check-stack-frames: cannot parse {name} in {path}")
    return eval(m.group(1).replace("_", ""), {})


# Syscall root must stay under half its slice (debug opt1 and release), so a
# frame regression trips this gate long before the guard page (#DF).
SYSCALL_FRACTION = 0.5


def budgets():
    entry = _const("crates/hal/src/syscall.rs", "ENTRY_STACK_BYTES")
    return {ROOT: min(entry - SLACK, int(entry * SYSCALL_FRACTION)),
            AP_ROOT: _const("crates/hal/src/smp.rs", "AP_STACK_PAGES") * 4096 - SLACK}


def load_procs(pdb):
    out = subprocess.run(["llvm-pdbutil", "dump", "--symbols", pdb],
                         capture_output=True, text=True, check=True).stdout
    procs = {}
    rx = re.compile(r"S_[GL]PROC32 \[size = \d+\] `(.*)`\n\s+parent = \d+, end = \d+, "
                    r"addr = 0001:(\d+), code size = (\d+)")
    for m in rx.finditer(out):
        start = TEXT_VMA + int(m.group(2))
        procs.setdefault(start, (m.group(1), int(m.group(3))))
    return procs


def load_insns(efi):
    hdr = subprocess.run(["objdump", "-h", efi], capture_output=True, text=True, check=True).stdout
    m = re.search(r"\.text\s+[0-9a-f]+\s+([0-9a-f]+)", hdr)
    assert m and int(m.group(1), 16) == TEXT_VMA, ".text VMA changed; update TEXT_VMA"
    dis = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn", "-j", ".text", efi],
                         capture_output=True, text=True, check=True).stdout
    insns = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t(.*)", line)
        if m:
            insns.append((int(m.group(1), 16), m.group(2).strip()))
    return insns


def analyze_image(efi, pdb):
    procs = load_procs(pdb)
    # Distinct monomorphizations can demangle to one name: key nodes by
    # address whenever a name is not unique.
    count = {}
    for n, _ in procs.values():
        count[n] = count.get(n, 0) + 1
    procs = {a: (n if count[n] == 1 else f"{n}@{a:x}", sz) for a, (n, sz) in procs.items()}
    insns = load_insns(efi)
    starts = sorted(procs)
    frames, edges, indirect = {}, {}, {}
    bodies = {}
    i = 0
    for s in starts:
        name, size = procs[s]
        while i < len(insns) and insns[i][0] < s:
            i += 1
        j = i
        body = []
        while j < len(insns) and insns[j][0] < s + size:
            body.append(insns[j][1]); j += 1
        bodies[name] = (s, size, body)
    for name, (s, size, body) in bodies.items():
        f, eax = 8, None
        for ins in body[:12]:
            if ins.startswith("push "):
                f += 8
            elif (m := re.match(r"mov\s+eax,0x([0-9a-f]+)$", ins)):
                eax = int(m.group(1), 16)
            elif ins == "sub    rsp,rax" and eax is not None:
                f += eax; break
            elif (m := re.match(r"sub\s+rsp,0x([0-9a-f]+)$", ins)):
                f += int(m.group(1), 16); break
        frames[name] = f
        out, ind = set(), 0
        for ins in body:
            m = re.match(r"(call|jmp)\s+0x([0-9a-f]+)", ins)
            if m:
                t = int(m.group(2), 16)
                if t in procs and t != s:
                    out.add(procs[t][0])
            elif ins.startswith("call ") or ins.startswith("jmp ") and ("QWORD" in ins or re.match(r"jmp\s+r", ins)):
                if ins.startswith("call "):
                    ind += 1
        edges[name] = out
        indirect[name] = ind
    return frames, edges, indirect


def graph(frames, edges, root):
    """Longest acyclic chain from root: (down depth per node, DAG edges, cut)."""
    edges = dict(edges)
    for k, vs in DECLARED_INDIRECT.items():
        if k in edges:
            edges[k] = set(edges[k]) | {v for v in vs if v in frames}
    down, onstack, cut, dag = {}, set(), set(), {}
    sys.setrecursionlimit(100000)

    def go(n):
        if n in down:
            return down[n][0]
        onstack.add(n)
        best, nxt, kids = 0, None, []
        for c in sorted(edges.get(n, ())):
            if c.startswith(PANIC_PREFIXES):
                continue
            if c in onstack:
                cut.add((n, c)); continue
            kids.append(c)
            d = go(c)
            if d > best:
                best, nxt = d, c
        onstack.discard(n)
        dag[n] = kids
        down[n] = (frames.get(n, 8) + best, nxt)
        return down[n][0]

    go(root)
    # longest root->n prefix (exclusive of n) over the DAG, in topo order
    order, seen = [], set()

    def topo(n):
        seen.add(n)
        for c in dag.get(n, ()):
            if c not in seen:
                topo(c)
        order.append(n)

    topo(root)
    up = {root: 0}
    for n in reversed(order):
        if n in up:
            for c in dag.get(n, ()):
                up[c] = max(up.get(c, -1), up[n] + frames.get(n, 8))
    return down, up, cut


def path_from(down, n):
    p = []
    while n is not None:
        p.append(n); n = down[n][1]
    return p


def verdict(frames, edges, indirect, limits, quiet=False):
    errs, worst = [], {}
    for root, limit in limits.items():
        if root not in frames:
            errs.append(f"root {root} not found in PDB"); continue
        for t in DECLARED_INDIRECT.get(root if root == ROOT else AP_HOOK_CALLERS[0], ()):
            if t not in frames:
                errs.append(f"declared indirect target {t} of {root} missing from PDB")
        down, up, cut = graph(frames, edges, root)
        depth = down[root][0]
        worst[root] = depth
        ind = sum(indirect.get(n, 0) for n in down)
        if depth > limit:
            errs.append(f"{root}: worst-case chain {depth} B > budget {limit} B")
        if not quiet:
            print(f"check-stack-frames: {root}: worst chain {depth} B, budget {limit} B "
                  f"({len(down)} fns, {len(cut)} recursion edges cut, {ind} indirect call sites unfollowed)")
            for n in path_from(down, root)[:40]:
                if frames.get(n, 0) >= 2048:
                    print(f"    {frames[n]:>6} B  {n[:140]}")
        for w, (r, cap) in WATCH.items():
            if r != root:
                continue
            if w not in frames:
                # Inlined (opt-level >= 1): its frame is part of its caller's,
                # which the chain bound below already covers.
                if not quiet:
                    print(f"  watch {w}: inlined (counted in caller frames)")
                continue
            if frames[w] > cap:
                errs.append(f"{w} frame {frames[w]} B > cap {cap} B")
            if w not in up:
                errs.append(f"watched fn {w} not reachable from {root} (call graph broken?)"); continue
            through = up[w] + down[w][0]
            if not quiet:
                print(f"  watch {w}: frame {frames[w]} B, deepest chain through it {through} B")
                if through > limit:
                    for n in path_from(down, w)[:40]:
                        if frames.get(n, 0) >= 2048:
                            print(f"      below {frames[n]:>6} B  {n[:130]}")
            if through > limit:
                errs.append(f"chain through {w} is {through} B > {root} budget {limit} B")
            worst["through:" + w] = through
    return errs, worst
def main(argv):
    selftest = "--selftest" in argv
    args = [a for a in argv if not a.startswith("--")]
    efi = args[0] if args else os.path.join(DBG, "boot-uefi.efi")
    pdb = args[1] if len(args) > 1 else os.path.join(os.path.dirname(efi), "boot_uefi.pdb")
    limits = budgets()
    frames, edges, indirect = analyze_image(efi, pdb)
    errs, worst = verdict(frames, edges, indirect, limits)
    rc = 0
    if errs:
        for e in errs:
            print("check-stack-frames: FAIL", e)
        rc = 1
    if selftest:
        w = "kernel::linux_abi::tasks::exit_process"
        muts = {
            "inflate exit_process frame (c29ccef3 shape)":
                (dict(frames, **{w: frames.get(w, 0) + 64 * 1024}), edges),
            "inflate switch_out_body within its cap but past the chain budget":
                (dict(frames, **{"kernel::linux_abi::tasks::switch_out_body": 16 * 1024,
                                 ROOT: frames.get(ROOT, 0) + limits[ROOT]}), edges),
            "inflate ap_dispatch frame past the AP stack":
                (dict(frames, **{"kernel::linux_abi::tasks::ap_dispatch": 70 * 1024}), edges),
            "grow the AP-root chain 4 KiB past the AP stack budget":
                (dict(frames, **{AP_ROOT: frames.get(AP_ROOT, 0) + 4096 + max(0, limits[AP_ROOT] - worst.get(AP_ROOT, 0))}), edges),
            "grow the syscall-root chain 4 KiB past the slice budget":
                (dict(frames, **{ROOT: frames.get(ROOT, 0) + 4096 + max(0, limits[ROOT] - worst[ROOT])}), edges),
            "drop declared handler edges (watched fns unreachable)":
                (frames, dict(edges, **{ROOT: set(), AP_ROOT: set(), AP_HOOK_CALLERS[0]: set()})),
        }
        saved = dict(DECLARED_INDIRECT)
        for desc, (fr, ed) in muts.items():
            if "drop" in desc:
                DECLARED_INDIRECT.clear()
            e, _ = verdict(fr, ed, indirect, limits, quiet=True)
            DECLARED_INDIRECT.update(saved)
            print(f"check-stack-frames: mutant {'KILLED' if e else 'SURVIVED'}: {desc}")
            if not e:
                rc = 1
    if rc == 0:
        print("check-stack-frames: OK")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
