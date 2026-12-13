#!/usr/bin/env python3
"""Call-site refinement lint for the Verus TLB shootdown proof (`tlb_ack`).

Verus proves, over the `Initiator` ghost action log, that
`tlb_ack::shootdown_rounds` returns `true` only if no CPU other than the
initiator is a target, or the log ends in a `certified` round: local flush
of `va`, publish of a generation fresh for the call, an IPI to every remote
target, then reads seeing every remote target's ack `>= g`; and
`lemma_trace_acked_implies_flushed` turns such acks (stored by `respond`,
read-before-flush) into "every target fully flushed after `g`".

That covers production only if the glue in `crates/hal/src/tlb.rs` really is
that `Initiator`/`Responder` and nothing else drives the shootdown state.
Checked here over every production file of `crates/hal/src` and
`crates/kernel/src` (`*_proofs.rs`, `*_tests.rs`, `cfg(test|kani)` modules
and Verus-only files excluded):

* `shootdown_rounds(` is called only by `tlb::flush_page_targets`, which
  holds the shootdown lock's generation counter (`w.guard`), binds the result
  to `ok` and returns `ok`; every public `flush_*` entry tail-returns
  `flush_page_targets(..)`;
* bare `shootdown(` is called only by `tlb_ack::shootdown_rounds`;
* `GEN.publish(` only in `X86::publish`, `GEN.ack(` only in
  `X86Responder::ack`, `GEN.acked(` only in `X86::acked` (and the waiter's
  `pending`), `GEN.read(` only in `X86Responder::read_gen`; the raw cells
  `REQ_GEN`/`ACK` are never written directly (only `GenCells` via `GEN`);
* the shootdown vector is sent (`TLB_VECTOR as u32`) only in `X86::send_ipi`,
  to `APIC_ID[cpu]` of the CPU the proof logged `Ipi(cpu)` for;
* `X86::is_target` is the H10 rule `wants_ipi(ONLINE, USER_CPU,
  rootset::holds)` (the mm's active set), `X86Responder::flush_all` runs
  `hw::flush_all()`, and `X86::local_flush` runs `plan_local`;
* `respond(` is called only by `respond_timed`, which is called only by
  `handle_ipi` (unpinned), `X86Waiter::answer` and `service_pending`
  (unpinned); the pin counters `PINNED` are raised and lowered only by
  `pinned_usercopy` at the Verus `tlb_pin::pin_slot`, and read only by
  `handle_ipi` (`tlb_pin::may_answer`) and `X86Waiter::pinned`
  (`tlb_pin::pinned_at`) at the CPU's own index; `impl Initiator`/`impl Responder` exist only for `X86`/
  `X86Responder` in production.

Syntactic lint, not a proof. `--mutants` re-runs the check on in-memory
mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TLB = "crates/hal/src/tlb.rs"
SMP = "crates/hal/src/smp.rs"
ACK = "crates/hal/src/tlb_ack.rs"
PROTO = "crates/hal/src/tlb_protocol.rs"

# sink regex -> {(file, enclosing fn)}
ALLOWED = {
    r"\btlb::register_cpu\(": {(SMP, "ap_entry64"), (SMP, "start_aps")},
    r"\bONLINE_CPUS\.(?:store|fetch_\w+|swap|compare_exchange\w*)\(": {(SMP, "ap_entry64")},
    r"\bshootdown_rounds\(": {(TLB, "flush_page_targets")},
    r"(?<![\w:.])shootdown\(": {(ACK, "shootdown_rounds")},
    r"\bGEN\.publish\(": {(TLB, "publish")},
    r"\bGEN\.ack\(": {(TLB, "ack")},
    r"\bGEN\.acked\(": {(TLB, "acked")},
    r"\bGEN\.pending\(": {(TLB, "pending")},
    r"\bGEN\.read\(": {(TLB, "read_gen")},
    # Raw cell writes: none outside `GenCells` (which names no static).
    r"\bREQ_GEN\s*\.\s*(?:store|fetch_\w+|swap|compare_exchange\w*)\(": set(),
    r"(?<![\w.])ACK\[[^\]]*\]\s*\.\s*(?:store|fetch_\w+|swap|compare_exchange\w*)\(": set(),
    r"\bTLB_VECTOR as u32": {(TLB, "send_ipi")},
    # Usercopy pin counters: raised/lowered only by `pinned_usercopy`, read
    # only through the Verus `tlb_pin` decisions (handle_ipi, waiter).
    r"\bPINNED\[[^\]]*\]\s*\.\s*(?:fetch_\w+|store|swap|compare_exchange\w*)\(": {(TLB, "pinned_usercopy")},
    r"\bPINNED\[[^\]]*\]\s*\.\s*load\(": {(TLB, "handle_ipi"), (TLB, "pinned")},
    r"(?<![\w:])respond\(": {(TLB, "respond_timed")},
    r"\brespond_timed\(": {(TLB, "handle_ipi"), (TLB, "answer"), (TLB, "service_pending")},
    r"\bimpl\s+Initiator\s+for\s+(\w+)": {(TLB, None)},
    r"\bimpl\s+Responder\s+for\s+(\w+)": {(TLB, None)},
}

# Required bodies: (file, impl-or-None, fn, [regexes that must all match]).
BODIES = [
    (SMP, None, "ap_entry64", [
        r"let index = ONLINE_CPUS\.load\(Ordering::Acquire\) as usize;\s*"
        r"crate::tlb::register_cpu\(index, base\);\s*crate::percpu::init_cpu\(index, false\);\s*"
        r"crate::syscall::ap_claim_syscall_stack\(\);\s*crate::trap::ap_install_tss\(index\);\s*"
        r"ONLINE_CPUS\.fetch_add\(1, Ordering::AcqRel\);",
    ]),
    (SMP, None, "start_aps", [r"crate::tlb::register_cpu\(0, lapic_base\);\s*crate::xstate::init_cpu\(true\);"]),
    (TLB, None, "register_cpu", [r'\A\s*assert!\(index < MAX_CPUS, "CPU outside shootdown coverage"\);']),
    (TLB, None, "register_cpu", [r"crate::tlb_ack::enroll\(&mut X86Join, index\);\s*$"]),
    (TLB, "impl crate::tlb_ack::Enrollment for X86Join", "extend_scan", [r"^\s*NCPUS\.fetch_max\(index as u32 \+ 1, Ordering::SeqCst\);\s*$"]),
    (TLB, "impl crate::tlb_ack::Enrollment for X86Join", "mark_online", [r"^\s*ONLINE\[index\]\.store\(true, Ordering::SeqCst\);\s*$"]),
    (TLB, None, "flush_all_cpus", [r"^\s*flush_all_cpus_scoped\(false\)\s*$"]),
    (TLB, None, "flush_all_cpus_scoped", [r"hw::flush_all\(\);\s*flush_page_targets\(0, user_only, 0, Kind::Full\)\s*$"]),
    (TLB, "impl crate::tlb_ack::Enrollment for X86Join", "flush_joiner", [r"hw::irq_off\(\|\| \{\s*hw::flush_all\(\);\s*prune_roots\(index\);\s*\}\);"]),
    (PROTO, None, "prune", [
        r"\A\s*let last = s\.last\(\);\s*let mut snap = \[0u64; SLOTS\];\s*let mut i = 0;\s*"
        r"while i < SLOTS \{\s*snap\[i\] = s\.get\(i\);\s*i \+= 1;\s*\}\s*"
        r"let \(plan, clear_ovf\) = crate::rootset_plan::prune_plan\(snap, cur, last, kernel\);\s*"
        r"let mut i = 0;\s*while i < SLOTS \{\s*if let Some\(v\) = plan\[i\] \{\s*"
        r"s\.set\(i, v\);\s*\}\s*i \+= 1;\s*\}\s*if clear_ovf \{\s*s\.set_ovf\(false\);\s*\}\s*\Z"]),
    (PROTO, "impl rootset::Slots for RootCells<'_>", "set", [r"\A\s*self\.slots\[i\]\.store\(v, Ordering::SeqCst\);\s*\Z"]),
    (PROTO, "impl rootset::Slots for RootCells<'_>", "set_ovf", [r"\A\s*self\.ovf\.store\(v, Ordering::SeqCst\);\s*\Z"]),
    (TLB, None, "CpuRoots", [r"\A\s*RootCells \{\s*slots: &ROOTS\[cpu\],\s*ovf: &ROOTS_OVF\[cpu\],\s*last: &LAST_NOTED\[cpu\],\s*\}\s*\Z"]),
    (PROTO, None, "holds", [r"\A\s*crate::rootset_plan::may_hold\(s\.ovf\(\), root, \|i\| s\.get\(i\)\)\s*\Z"]),
    (PROTO, "impl rootset::Slots for RootCells<'_>", "get", [r"\A\s*self\.slots\[i\]\.load\(Ordering::SeqCst\)\s*\Z"]),
    (PROTO, "impl rootset::Slots for RootCells<'_>", "ovf", [r"\A\s*self\.ovf\.load\(Ordering::SeqCst\)\s*\Z"]),
    (TLB, "impl Initiator for X86", "is_target",
     [r"\A\s*wants_ipi\(\s*ONLINE\[cpu\]\.load\(Ordering::SeqCst\),\s*self\.user_only,\s*"
      r"\|\| USER_CPU\[cpu\]\.load\(Ordering::SeqCst\),\s*self\.root,\s*"
      r"\|\| rootset::holds\(&CpuRoots\(cpu\), self\.root\),\s*\)\s*\Z"]),
    (TLB, "impl Initiator for X86", "publish", [r"^\s*GEN\.publish\(generation\);\s*$"]),
    (TLB, "impl Initiator for X86", "acked", [r"^\s*GEN\.acked\(cpu\)\s*$"]),
    (TLB, "impl Initiator for X86", "cpus", [r"^\s*NCPUS\.load\(Ordering::SeqCst\) as usize\s*$"]),
    (TLB, "impl Initiator for X86", "self_index", [r"^\s*self\.me\s*$"]),
    (TLB, "impl Initiator for X86", "send_ipi", [r"APIC_ID\[cpu\]\.load", r"0x4000 \| TLB_VECTOR as u32"]),
    (TLB, "impl Initiator for X86", "local_flush", [r"plan_local\(hw::caps\(\), va, hw::current_pcid\(\)\)", r"hw::exec\(op\)"]),
    (TLB, "impl Responder for X86Responder", "read_gen", [r"^\s*GEN\.read\(\)\s*$"]),
    (TLB, "impl Responder for X86Responder", "flush_all", [
        r"hw::irq_off\(\|\| \{\s*let k = KERNEL_ROOT\.load\(Ordering::SeqCst\);\s*"
        r"if k != 0 \{\s*hw::adopt_kernel_root\(k, BOOTSTRAP_ROOT\.load\(Ordering::Acquire\)\);\s*\}\s*"
        r"hw::flush_all\(\);\s*prune_roots\(self_index\(\)\);\s*\}\);" ]),
    (TLB, "impl Responder for X86Responder", "ack", [r"^\s*GEN\.ack\(cpu, generation\);\s*$"]),
    (ACK, None, "wants_ipi", [r"online && \(!user_only \|\| user\(\)\) && \(root == 0 \|\| holds\(\)\)"]),
    (TLB, None, "flush_page_targets", [
        r"let root = if user_only \{\s*effective_root\(root, kernel_root\(\)\)\s*\} else \{\s*0\s*\};\s*let me = self_index\(\);",
        r"Wait::GiveUp => \{\s*TIMEOUT_TAINT\.record_flush_failure\(\);\s*FAILED\.fetch_add\(1, Ordering::Relaxed\);\s*return false;",
        r"let Some\(mut generation\) = w\.guard else \{\s*TIMEOUT_TAINT\.record_flush_failure\(\);\s*return false;\s*\};\s*"
        r"let recovering = kind == Kind::Full && !user_only && TIMEOUT_TAINT\.begin_flush_recovery\(\);\s*"
        r"if recovering \{\s*#\[cfg\([^\]]+\)\]\s*hw::flush_all\(\);\s*\}\s*"
        r"let mut a = X86 \{\s*me,\s*user_only,\s*root,\s*\};",
        r"let ok = crate::tlb_ack::shootdown_rounds\(&mut generation, &mut a, va, SPINS, TIMEOUT_RETRIES\);\s*"
        r"if !ok \{\s*TIMEOUT_TAINT\.record_flush_failure\(\);\s*\} else if recovering \{\s*TIMEOUT_TAINT\.commit_flush_recovery\(\);\s*\}",
        r"\n\s*ok\s*$"]),
    (TLB, "impl Recovery", "begin_flush_recovery", [r"self\.0\s*\.compare_exchange\(Self::DIRTY,\s*Self::RECOVERING,\s*Ordering::SeqCst,\s*Ordering::SeqCst\)\s*\.is_ok\(\)"]),
    (TLB, "impl Recovery", "record_flush_failure", [r"\A\s*self\.0\.store\(Self::DIRTY, Ordering::SeqCst\);\s*\Z"]),
    (TLB, "impl Recovery", "flush_tainted", [r"\A\s*self\.0\.load\(Ordering::SeqCst\) != Self::CLEAN\s*\Z"]),
    (TLB, None, "stale_possible", [r"\A\s*TIMEOUT_TAINT\.flush_tainted\(\)\s*\Z"]),
    (TLB, "impl Recovery", "commit_flush_recovery", [r"self\.0\.compare_exchange\(\s*Self::RECOVERING,\s*Self::CLEAN,\s*Ordering::SeqCst,\s*Ordering::SeqCst,?\s*\)"]),
    (TLB, None, "handle_ipi",
     [r"if me < MAX_CPUS\s*&& crate::tlb_pin::may_answer\(me, MAX_CPUS, PINNED\[me\]\.load\(Ordering::Acquire\)\)\s*\{\s*respond_timed\(me\);"]),
    (TLB, "impl Waiter for X86Waiter", "pinned",
     [r"^\s*self\.me < MAX_CPUS\s*&& crate::tlb_pin::pinned_at\(\s*self\.me,\s*MAX_CPUS,\s*PINNED\[self\.me\]\.load\(Ordering::Acquire\),?\s*\)\s*$"]),
    (TLB, None, "pinned_usercopy",
     [r"let me = crate::tlb_pin::pin_slot\(self_index\(\), MAX_CPUS\);\s*PINNED\[me\]\.fetch_add\(1, Ordering::AcqRel\);\s*let r = f\(\);\s*PINNED\[me\]\.fetch_sub\(1, Ordering::AcqRel\);"]),
    (TLB, None, "service_pending", [r"if w\.pending\(\) && !w\.pinned\(\) \{\s*respond_timed\(me\);"]),
    (TLB, None, "respond_timed", [r"respond\(&mut X86Responder, me\);"]),
    (ACK, None, "respond", [r"let g = r\.read_gen\(\);\s*r\.flush_all\(\);\s*r\.ack\(cpu, after_publish\(g\)\);"]),
]
FLUSH_ENTRIES = ["flush_page_scoped", "flush_page_root", "flush_root_cpus", "flush_all_cpus_scoped"]
IMPLS = {"Initiator": {"X86"}, "Responder": {"X86Responder"}}


def block_end(src, i):
    depth, j = 0, i
    while j < len(src):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return j


def fn_spans(src):
    out = []
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^{;]*?>)?\s*\(", src):
        i = src.find("{", m.end())
        semi = src.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue
        out.append((m.group(1), m.start(), block_end(src, i)))
    return out


def test_spans(src):
    out = []
    pat = r"#\[cfg\((?:test|kani|any\(test, ?kani\))\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{"
    for m in re.finditer(pat, src):
        out.append((m.start(), block_end(src, m.end() - 1)))
    return out


def strip_comments(src):
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)


def files():
    for d in ("crates/hal/src", "crates/kernel/src"):
        for p in sorted((ROOT / d).rglob("*.rs")):
            n = p.name
            if n.endswith("_proofs.rs") or n.endswith("_tests.rs") or n == "proofs.rs":
                continue
            yield str(p.relative_to(ROOT))


def ghost_only(src):
    return re.search(r"^#!\[cfg\(verus_keep_ghost\)\]", src, re.M) is not None


def fn_body(src, impl, name):
    """Body text of `fn name` (inside `impl` when given), or None."""
    lo, hi = 0, len(src)
    if impl:
        m = re.search(re.escape(impl) + r"\s*\{", src)
        if not m:
            return None
        lo, hi = m.start(), block_end(src, m.end() - 1)
    for n, a, b in fn_spans(src):
        if n == name and lo <= a < hi:
            return src[src.find("{", a) + 1:b]
    return None


def check(srcs):
    errs, seen = [], set()
    for f, raw in srcs.items():
        src = strip_comments(raw)
        spans = tests = None
        for pat, allowed in ALLOWED.items():
            for m in re.finditer(pat, src):
                if spans is None:
                    spans, tests = fn_spans(src), test_spans(src)
                pos = m.start()
                if any(a < pos < b for a, b in tests):
                    continue
                if re.search(r"\bfn\s*$", src[max(0, pos - 8):pos]):
                    continue  # definition, not a call
                line = src.count("\n", 0, pos) + 1
                encl = [x for x in spans if x[1] <= pos <= x[2]]
                name = max(encl, key=lambda x: x[1])[0] if encl else None
                if pat.startswith(r"\bimpl"):
                    trait = "Initiator" if "Initiator" in pat else "Responder"
                    if f != TLB or m.group(1) not in IMPLS[trait]:
                        errs.append(f"{f}:{line}: production `impl {trait} for {m.group(1)}` is not the reviewed X86 glue")
                    seen.add((pat, (TLB, None)))
                    continue
                if (f, name) in allowed:
                    seen.add((pat, (f, name)))
                else:
                    errs.append(f"{f}:{line}: `{m.group(0)}` in `{name}` bypasses the Verus tlb_ack glue")
    for f, impl, name, pats in BODIES:
        body = fn_body(strip_comments(srcs[f]), impl, name)
        if body is None:
            errs.append(f"{f}: `{name}` ({impl or 'free fn'}) not found")
            continue
        for p in pats:
            if not re.search(p, body, re.M):
                errs.append(f"{f}: `{name}` ({impl or 'free fn'}) no longer matches `{p}`")
    smp = strip_comments(srcs[SMP])
    if len(re.findall(r"\bONLINE_CPUS\.(?:store|fetch_\w+|swap|compare_exchange\w*)\(", smp)) != 1:
        errs.append("expected exactly one SMP check-in publication")
    tlb = strip_comments(srcs[TLB])
    for e in FLUSH_ENTRIES:
        body = fn_body(tlb, None, e)
        if body is None or not re.search(r"\n\s*flush_page_targets\([^;]*\)\s*$", body):
            errs.append(f"{TLB}: `{e}` does not tail-return flush_page_targets(..)")
    for pat, allowed in ALLOWED.items():
        for key in allowed:
            if (pat, key) not in seen:
                errs.append(f"stale row {key} for `{pat}`: no site found")
    return errs


MUTANTS = [
    ("recovery exposed as clean", TLB, "!= Self::CLEAN", "== Self::DIRTY"),
    ("failure preserves recovery credit", TLB, "self.0.store(Self::DIRTY,", "self.0.store(Self::RECOVERING,"),
    ("pinned failure goes unrecorded", TLB, "Wait::GiveUp => {\n                TIMEOUT_TAINT.record_flush_failure();", "Wait::GiveUp => {"),
    ("recovery clears peer failure", TLB, "Self::RECOVERING, Self::CLEAN,", "Self::DIRTY, Self::CLEAN,"),
    ("scoped recovery clears global taint", TLB, "!user_only && TIMEOUT_TAINT.begin_flush_recovery()", "TIMEOUT_TAINT.begin_flush_recovery()"),
    ("recovery omits second local flush", TLB, "        hw::flush_all();\n    }\n    let mut a = X86", "    }\n    let mut a = X86"),
    ("broadcast narrowed at adapter", TLB, "        user_only,\n        root,\n    };", "        user_only: true,\n        root,\n    };"),
    ("early extra AP check-in", SMP, "crate::lapic::software_enable(base, 0xFF);",
     "ONLINE_CPUS.fetch_add(1, Ordering::AcqRel); crate::lapic::software_enable(base, 0xFF);"),
    ("AP borrows BSP enrollment", SMP, "register_cpu(index, base)", "register_cpu(0, base)"),
    ("BSP omits enrollment", SMP, "crate::tlb::register_cpu(0, lapic_base);", ""),
    ("uncovered CPU silently checks in", TLB, 'assert!(index < MAX_CPUS, "CPU outside shootdown coverage");', 'if index >= MAX_CPUS { return; }'),
    ("root scan aliases first CPU", TLB, "slots: &ROOTS[cpu],", "slots: &ROOTS[0],"),
    ("root scan ignores overflow", PROTO, "may_hold(s.ovf(), root,", "may_hold(false, root,"),
    ("root scan repeats first slot", PROTO, "self.slots[i].load(Ordering::SeqCst)", "self.slots[0].load(Ordering::SeqCst)"),
    ("overflow scan loses SC", PROTO, "self.ovf.load(Ordering::SeqCst)", "self.ovf.load(Ordering::Relaxed)"),
    ("flush_page_targets reports success regardless of the rounds",
     TLB, "\n    ok\n}\n\n/// Extra request rounds", "\n    true\n}\n\n/// Extra request rounds"),
    ("flush_page_targets uses a local counter instead of the locked generation",
     TLB, "let ok = crate::tlb_ack::shootdown_rounds(&mut generation,",
     "let mut g0 = 0u64; let _ = &generation; let ok = crate::tlb_ack::shootdown_rounds(&mut g0,"),
    ("flush_page_targets calls an unproved single round",
     TLB, "let ok = crate::tlb_ack::shootdown_rounds(&mut generation, &mut a, va, SPINS, TIMEOUT_RETRIES);",
     "let ok = crate::tlb_ack::shootdown_rounds(&mut generation, &mut a, va, SPINS, TIMEOUT_RETRIES);\n    let ok = ok || shootdown(&mut generation, &mut a, va, SPINS);"),
    ("all CPU flush filters user CPUs", TLB, "    flush_all_cpus_scoped(false)\n", "    flush_all_cpus_scoped(true)\n"),
    ("scan reads relaxed bound", TLB, "NCPUS.load(Ordering::SeqCst) as usize", "NCPUS.load(Ordering::Relaxed) as usize"),
    ("enrollment substitutes CPU zero", TLB, "enroll(&mut X86Join, index)", "enroll(&mut X86Join, 0)"),
    ("enrollment omits final CPU", TLB, "NCPUS.fetch_max(index as u32 + 1", "NCPUS.fetch_max(index as u32"),
    ("enrollment loses SC", TLB, "ONLINE[index].store(true, Ordering::SeqCst)", "ONLINE[index].store(true, Ordering::Release)"),
    ("target user observation loses SC", TLB, "|| USER_CPU[cpu].load(Ordering::SeqCst),", "|| USER_CPU[cpu].load(Ordering::Acquire),"),
    ("target substitutes root zero", TLB, "            self.root,\n            || rootset::holds", "            0,\n            || rootset::holds"),
    ("is_target ignores the root set (mm active set)",
     TLB, "            || rootset::holds(&CpuRoots(cpu), self.root),", "            || true,"),
    ("send_ipi targets a different CPU than logged",
     TLB, "            APIC_ID[cpu].load(Ordering::Acquire),\n            0x4000 | TLB_VECTOR as u32,",
     "            APIC_ID[0].load(Ordering::Acquire),\n            0x4000 | TLB_VECTOR as u32,"),
    ("responder acks without a full flush",
     TLB, "            hw::flush_all();\n            // Keep the owner", "            // Keep the owner"),
    ("polling responder re-enables IRQ before pruning", TLB,
     "            prune_roots(self_index());\n        });", "        });\n        prune_roots(self_index());"),
    ("enrollment prune outside IRQ guard", TLB,
     "            prune_roots(index);\n        });", "        });\n        prune_roots(index);"),
    ("prune drops overflow before slot writes", PROTO, "if let Some(v) = plan[i] {",
     "s.set_ovf(false); if let Some(v) = plan[i] {"),
    ("prune overwrites slot zero", PROTO, "s.set(i, v);", "s.set(0, v);"),
    ("prune loses SC slot publication", PROTO, "self.slots[i].store(v, Ordering::SeqCst);",
     "self.slots[i].store(v, Ordering::Relaxed);"),
    ("polling responder skips bootstrap adoption", TLB,
     "hw::adopt_kernel_root(k, BOOTSTRAP_ROOT.load(Ordering::Acquire));", ""),
    ("responder samples bootstrap instead of published kernel root", TLB,
     "let k = KERNEL_ROOT.load(Ordering::SeqCst);\n            if k != 0 {",
     "let k = BOOTSTRAP_ROOT.load(Ordering::SeqCst);\n            if k != 0 {"),
    ("pinned CPU answers from the IPI handler",
     TLB, "    if me < MAX_CPUS && crate::tlb_pin::may_answer(me, MAX_CPUS, PINNED[me].load(Ordering::Acquire))\n    {",
     "    if me < MAX_CPUS\n    {"),
    ("waiter reads the pin counter without the verified decision",
     TLB, "            && crate::tlb_pin::pinned_at(self.me, MAX_CPUS, PINNED[self.me].load(Ordering::Acquire))",
     "            && PINNED[self.me].load(Ordering::Acquire) != 0"),
    ("usercopy pin raises a slot other than the verified pin_slot",
     TLB, "let me = crate::tlb_pin::pin_slot(self_index(), MAX_CPUS);", "let me = self_index() % MAX_CPUS;"),
    ("pin counter dropped outside pinned_usercopy",
     TLB, "pub fn service_pending() {\n", "pub fn service_pending() {\n    PINNED[0].store(0, Ordering::Release);\n"),
    ("IPI handler answers from a different CPU's pin slot",
     TLB, "crate::tlb_pin::may_answer(me, MAX_CPUS, PINNED[me].load(Ordering::Acquire))",
     "crate::tlb_pin::may_answer(me, MAX_CPUS, PINNED[0].load(Ordering::Acquire))"),
    ("someone acks directly from outside the responder",
     TLB, "pub fn service_pending() {\n", "pub fn service_pending() {\n    GEN.ack(0, u64::MAX);\n"),
    ("a flush entry drops the shootdown result",
     TLB, "    flush_page_targets(0, user_only, 0, Kind::Full)\n",
     "    let _ = flush_page_targets(0, user_only, 0, Kind::Full);\n    true\n"),
    ("respond acks a re-read generation",
     ACK, "    r.ack(cpu, after_publish(g));", "    let late = r.read_gen(); r.ack(cpu, after_publish(late));"),
    ("raw ACK cell written outside GenCells",
     TLB, "pub fn stale_possible() -> bool {\n", "pub fn stale_possible() -> bool {\n    ACK[0].store(u64::MAX, Ordering::Release);\n"),
]


def main():
    srcs = {f: (ROOT / f).read_text() for f in files()}
    srcs = {f: s for f, s in srcs.items() if not ghost_only(s)}
    errs = check(srcs)
    for e in errs:
        print(f"[shootdown-sites] FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print("[shootdown-sites] production TLB shootdown glue routes through the Verus tlb_ack decisions")
    if "--mutants" in sys.argv:
        bad = 0
        for what, f, old, new in MUTANTS:
            if srcs[f].count(old) != 1:
                print(f"[shootdown-sites] FAIL mutant '{what}': pattern not found exactly once in {f}", file=sys.stderr)
                bad = 1
                continue
            mut = dict(srcs)
            mut[f] = srcs[f].replace(old, new)
            if check(mut):
                print(f"[shootdown-sites] killed mutant: {what}")
            else:
                print(f"[shootdown-sites] FAIL mutant survived: {what}", file=sys.stderr)
                bad = 1
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
