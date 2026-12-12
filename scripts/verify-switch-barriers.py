#!/usr/bin/env python3
"""Call-site refinement lint: production core scheduling and cross-tenant
barriers are exactly the Verus/Kani-proved transitions.

Proved elsewhere (unbounded):
* Verus `switch_fence` (crates/hal/src/switch_fence.rs): `enter_on` issues
  exactly the barriers `switch_actions(prev, next, p)` names (IBPB, L1D,
  VERW last) and reports a switch iff `prev != next`; `lemma_issued_clean`
  replays the issued log on the residue model.
* Verus `coresched` + Kani `coresched_induct`: any interleaving of the step
  fns `gate_begin` / `gate_word_step` / `gate_fenced` (claim, release, fence)
  over the core word never co-runs two tenants on one core and every entry
  is fenced per `switch_actions`.

Those proofs cover production only if production has no other route to the
state they model. Checked here over every production file of
`crates/hal/src` and `crates/kernel/src` (test/kani modules, `verus!` blocks
and proof-only files excluded):

Barriers (every cross-tenant switch path is fenced):
* the per-CPU fenced-tenant word `percpu::TENANT` is written only by
  `set_current_tenant`, which is called only by `mitigation::enter_tenant`;
* `enter_tenant` records the new tenant first, returns early only when it
  equals the previous one (`switch_actions` is then empty, Verus
  `lemma_same_tenant_free`), and otherwise runs the verified `enter_on`;
* the raw primitives `ibpb_barrier`/`l1d_flush`/`verw_mds_clear` are called
  only by the `BarrierHw for Hw` glue (one primitive each), and the x86
  primitives really are `wrmsr IA32_PRED_CMD`, `wrmsr IA32_FLUSH_CMD`, `verw`;
* `enter_tenant` is called only by `percpu::gate_for` (every Ring 3 entry and
  return-path switch: `ring3_enter` (run_user, incl. `ap_dispatch` /
  `switch_out` resumes via `resume_user`), `ring3_gate` (SwitchTask/preempt
  return), `ring3_resume`, nested `ring3_exit`) and by the kernel's
  acceptance launcher right after `begin_session` (asserting it fenced);
  `scripts/verify-ring3-gate.py` checks every Ring 3 entry holds a `Gated`
  token, which only `gate_for` mints after `enter_tenant`.

Claims/releases (no untracked claim/release site):
* the core word `CORE_WORD` changes only through `word_update`'s CAS, called
  only by `word_step`, which installs exactly `coresched::gate_word_step`'s
  word; `core_claim`/`core_release` are called only by `gate_word_step`;
* `word_step` runs only in `gate_for` (Rel/Claim loop) and the outermost
  `ring3_exit` (Kern step with the CPU's held claim); `HELD` is written only
  there, from the step state; `GateCpu` is built only by the verified step
  fns and that `ring3_exit` Kern state.

Syntactic lint, not a proof. `--mutants` re-runs it on in-memory mutations
(each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MIT = "crates/hal/src/mitigation.rs"
FEN = "crates/hal/src/switch_fence.rs"
PC = "crates/hal/src/percpu.rs"
CS = "crates/hal/src/coresched.rs"
PG = "crates/hal/src/paging.rs"
KL = "crates/kernel/src/lib.rs"
ATOMIC_W = r"\s*\.\s*(?:store|swap|fetch_\w+|compare_exchange\w*)\("

# (regex, only-in-file or None) -> allowed {(file, enclosing fn)}
ALLOWED = {
    (r"\bset_current_tenant\(", None): {(MIT, "enter_tenant")},
    (r"(?<![\w.])TENANT\s*\[[^\]]*\]" + ATOMIC_W, None): {(PC, "set_current_tenant")},
    (r"(?<![\w:.])ibpb_barrier\(", None): {(MIT, "ibpb")},
    (r"(?<![\w:.])l1d_flush\(", None): {(MIT, "l1d")},
    (r"(?<![\w:.])verw_mds_clear\(", None): {(MIT, "verw")},
    (r"\bissue_on\(", None): {(MIT, "issue"), (FEN, "enter_on")},
    (r"\benter_on\(", None): {(MIT, "enter_tenant")},
    (r"(?<![\w:.])issue\(", MIT): {(MIT, "cross_tenant_barrier")},
    (r"\benter_tenant\(", None): {(PC, "gate_for"), (KL, "run_fixture_as")},
    (r"\bcross_tenant_barrier\(", None): {(PG, "switch_tenant_pml4")},
    (r"\bswitch_tenant_pml4\(", None): set(),
    (r"\bcore_claim\(", None): {(CS, "gate_word_step")},
    (r"\bcore_release\(", None): {(CS, "gate_word_step")},
    (r"\bgate_word_step\(", None): {(PC, "word_step")},
    (r"\bword_update\(", PC): {(PC, "word_step")},
    (r"(?<![\w.])word_step\(", PC): {(PC, "gate_for"), (PC, "ring3_exit")},
    (r"(?<![\w.])CORE_WORD\s*\[[^\]]*\]" + ATOMIC_W, None): set(),
    (r"(?<![\w.])HELD\s*\[[^\]]*\]" + ATOMIC_W, None): {(PC, "gate_for"), (PC, "ring3_exit")},
    (r"(?<![\w.])gate_for\(", PC): {(PC, "ring3_gate"), (PC, "ring3_resume"), (PC, "ring3_enter"), (PC, "ring3_exit")},
    (r"\bgate_begin\(", None): {(PC, "gate_for")},
    (r"\bgate_fenced\(", None): {(PC, "gate_for")},
    (r"\bGateCpu\s*\{\s*\w+\s*[:,]", None): {
        (CS, "gate_begin"), (CS, "gate_word_step"), (CS, "gate_fenced"), (PC, "ring3_exit")},
    (r"\bimpl\s+(?:\w+::)*BarrierHw\s+for\s+(\w+)", None): {(MIT, None)},
}

# (file, impl/mod or None, fn, [regexes that must all match the body]).
BODIES = [
    (PC, None, "set_current_tenant", [r"^\s*TENANT\[cpu_id\(\)\]\.swap\(id, Ordering::AcqRel\)\s*$"]),
    (MIT, None, "enter_tenant", [
        r"^\s*let prev = crate::percpu::set_current_tenant\(id\);\s*if prev == id \{\s*return false;\s*\}",
        r"let fenced = switch_fence::enter_on\(&mut Hw, prev, id, current_policy\(\)\);",
        r"\btrue\s*$"]),
    (MIT, None, "issue", [r"^\s*switch_fence::issue_on\(&mut Hw, a\);\s*$"]),
    (MIT, None, "cross_tenant_barrier", [r"^\s*issue\(policy\(caps\)\);\s*$"]),
    (MIT, "impl switch_fence::BarrierHw for Hw", "ibpb", [r"^\s*ibpb_barrier\(\);\s*$"]),
    (MIT, "impl switch_fence::BarrierHw for Hw", "l1d", [r"^\s*l1d_flush\(\);\s*$"]),
    (MIT, "impl switch_fence::BarrierHw for Hw", "verw", [r"^\s*verw_mds_clear\(\);\s*$"]),
    (MIT, "mod imp", "ibpb_barrier", [r"\"wrmsr\",\s*in\(\"ecx\"\) IA32_PRED_CMD,\s*in\(\"eax\"\) 1u32"]),
    (MIT, "mod imp", "l1d_flush", [r"\"wrmsr\",\s*in\(\"ecx\"\) IA32_FLUSH_CMD,\s*in\(\"eax\"\) 1u32"]),
    (MIT, "mod imp", "verw_mds_clear", [r"asm!\(\"verw \[\{0\}\]\""]),
    # Pin both proof-only blocks too: a runtime early return between them
    # must not be mistaken for ghost instrumentation.
    (FEN, None, "enter_on", [r"\A\s*" + re.escape("""let a = switch_actions(prev, next, p);
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost start = hw.log().len() as int; }
    issue_on(hw, a);
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost issued = hw.log().skip(start);
        assert(issued =~= seq_for(a));
        assert forall|res: (u64, u64, u64)| #[trigger] apply(res, next, issued)
            == after(res, next, a) by {
            lemma_issued_clean(p, prev, res, next);
        }
    }
    prev != next""") + r"\s*\Z"]),
    (PG, None, "switch_tenant_pml4", [r"cross_tenant_barrier\(caps\);\s*switch_pml4\("]),
    (KL, None, "run_fixture_as", [
        r"let tenant = hal::percpu::begin_session\(\);\s*assert!\(\s*hal::mitigation::enter_tenant\(tenant\),"]),
    (PC, None, "gate_for", [
        r"let mut g = gate_begin\(HELD\[cpu\]\.load\(Ordering::Acquire\), want\);",
        r"while matches!\(g\.ph, Ph::Rel \| Ph::Claim\) \{[^}]*g = word_step\(w, g\);",
        r"HELD\[cpu\]\.store\(g\.held, Ordering::Release\);\s*crate::mitigation::enter_tenant\(g\.want\);\s*let g = gate_fenced\(g\);",
        r"let w = &CORE_WORD\[core_slot\(cpu\)\];"]),
    (PC, None, "word_step", [
        r"word_update\(w, \|x\| \{\s*let \(n, nw\) = crate::coresched::gate_word_step\(g, x\);\s*next\.set\(n\);\s*nw\s*\}\);\s*next\.get\(\)"]),
    (PC, None, "word_update", [
        r"let Some\(next\) = f\(cur\) else \{ return false \};",
        r"match w\.compare_exchange_weak\(cur, next, Ordering::AcqRel, Ordering::Acquire\) \{\s*Ok\(_\) => return true,\s*Err\(x\) => cur = x,"]),
    (PC, None, "ring3_exit", [
        r"if d == 1 \{\s*let held = HELD\[cpu\]\.swap\(NO_TENANT, Ordering::AcqRel\);\s*let g = crate::coresched::GateCpu \{\s*held,\s*want: NO_TENANT,\s*ph: crate::coresched::Ph::Kern,\s*\};\s*let _ = word_step\(&CORE_WORD\[core_slot\(cpu\)\], g\);",
        r"let outer = GATE_STACK\[cpu\]\[d - 2\]\.load\(Ordering::Acquire\);\s*let _restored = gate_for\(cpu, outer\);"]),
    (PC, None, "ring3_gate", [r"\n\s*gate_for\(cpu, want\)\s*$"]),
    (PC, None, "ring3_resume", [r"\n\s*gate_for\(cpu, want\)\s*$"]),
    (PC, None, "ring3_enter", [r"\n\s*gate_for\(cpu, want\)\s*$"]),
]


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


def skip_spans(src):
    """cfg(test|kani) modules and `verus! { .. }` ghost blocks."""
    out = []
    pat = r"#\[cfg\((?:test|kani|any\(test, ?kani\))\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{"
    for m in re.finditer(pat, src):
        out.append((m.start(), block_end(src, m.end() - 1)))
    for m in re.finditer(r"\bverus!\s*\{", src):
        out.append((m.start(), block_end(src, m.end() - 1)))
    return out


def strip(src):
    """Blank out comments and attribute specs (verus_spec ensures clauses)."""
    src = re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)
    return re.sub(r"#\[cfg_attr\(verus_keep_ghost,[^\]]*?\)\)\]",
                  lambda m: re.sub(r"[^\n]", " ", m.group(0)), src, flags=re.S)


def files():
    for d in ("crates/hal/src", "crates/kernel/src"):
        for p in sorted((ROOT / d).rglob("*.rs")):
            n = p.name
            if n.endswith("_proofs.rs") or n.endswith("_tests.rs") or n in ("proofs.rs", "coresched_induct.rs"):
                continue
            yield str(p.relative_to(ROOT))


def ghost_only(src):
    return re.search(r"^#!\[cfg\((?:verus_keep_ghost|kani|test)\)\]", src, re.M) is not None


def fn_body(src, scope, name):
    lo, hi = 0, len(src)
    if scope:
        m = re.search(re.escape(scope) + r"\s*\{", src)
        if not m:
            return None
        lo, hi = m.start(), block_end(src, m.end() - 1)
    for n, a, b in fn_spans(src):
        if n == name and lo <= a < hi:
            return src[src.find("{", a) + 1:b]
    return None


_STRIP = {}


def stripped(raw):
    if raw not in _STRIP:
        _STRIP[raw] = strip(raw)
    return _STRIP[raw]


# (file, fn, call) that must appear exactly once in the fn body.
ONCE = [
    (PC, "gate_for", "enter_tenant("),
    (PC, "gate_for", "gate_fenced("),
    (MIT, "enter_tenant", "enter_on("),
    (MIT, "enter_tenant", "set_current_tenant("),
]


_SITES = {}


def file_sites(f, raw):
    key = (f, raw)
    if key in _SITES:
        return _SITES[key]
    errs, seen = [], set()
    src = stripped(raw)
    spans = skips = None
    for (pat, only), allowed in ALLOWED.items():
        if only and f != only:
            continue
        for m in re.finditer(pat, src):
            if spans is None:
                spans, skips = fn_spans(src), skip_spans(src)
            pos = m.start()
            if any(a < pos < b for a, b in skips):
                continue
            if re.search(r"\bfn\s*$", src[max(0, pos - 8):pos]):
                continue  # definition
            line = src.count("\n", 0, pos) + 1
            if pat.startswith(r"\bimpl"):
                if f != MIT or m.group(1) != "Hw":
                    errs.append(f"{f}:{line}: `impl BarrierHw for {m.group(1)}` is not the reviewed Hw glue")
                seen.add((pat, (MIT, None)))
                continue
            encl = [x for x in spans if x[1] <= pos <= x[2]]
            name = max(encl, key=lambda x: x[1])[0] if encl else None
            if (f, name) in allowed:
                seen.add((pat, (f, name)))
            else:
                errs.append(f"{f}:{line}: `{m.group(0).strip()}` in `{name}` is an untracked barrier/claim site")
    _SITES[key] = (errs, seen)
    return errs, seen


def check(srcs):
    errs, seen = [], set()
    for f, name, call in ONCE:
        body = fn_body(stripped(srcs[f]), None, name) or ""
        if body.count(call) != 1:
            errs.append(f"{f}: `{name}` calls `{call}` {body.count(call)} times (want exactly 1)")
    for f, raw in srcs.items():
        e, sn = file_sites(f, raw)
        errs += e
        seen |= sn
    for f, scope, name, pats in BODIES:
        body = fn_body(stripped(srcs[f]), scope, name)
        if body is None:
            errs.append(f"{f}: `{name}` ({scope or 'free fn'}) not found")
            continue
        for p in pats:
            if not re.search(p, body, re.M):
                errs.append(f"{f}: `{name}` ({scope or 'free fn'}) no longer matches `{p}`")
    for (pat, _), allowed in ALLOWED.items():
        for key in allowed:
            if (pat, key) not in seen:
                errs.append(f"stale row {key} for `{pat}`: no site found")
    return errs


MUTANTS = [
    ("skip verified issue after action selection", FEN,
     "    issue_on(hw, a);", "    return false; issue_on(hw, a);"),
    ("gate_for drops the fence (Ring 3 entered with another tenant's residue)",
     PC, "    crate::mitigation::enter_tenant(g.want);\n", "    let _ = g.want;\n"),
    ("gate_for fences before taking the claim",
     PC, "    let mut g = gate_begin(HELD[cpu].load(Ordering::Acquire), want);\n",
     "    crate::mitigation::enter_tenant(want);\n    let mut g = gate_begin(HELD[cpu].load(Ordering::Acquire), want);\n"),
    ("enter_tenant skips the barriers on a tenant change",
     MIT, "    if prev == id {\n        return false;\n    }\n    let t0",
     "    if prev != id {\n        return false;\n    }\n    let t0"),
    ("enter_tenant issues the policy by hand (unverified glue)",
     MIT, "    let fenced = switch_fence::enter_on(&mut Hw, prev, id, current_policy());",
     "    let fenced = true;\n    issue(current_policy());"),
    ("Hw glue maps IBPB onto the L1D flush",
     MIT, "    fn ibpb(&mut self) {\n        ibpb_barrier();", "    fn ibpb(&mut self) {\n        l1d_flush();"),
    ("verw primitive no longer executes VERW",
     MIT, 'asm!("verw [{0}]", in(reg) &ds, options(nostack));', 'asm!("nop", options(nostack)); let _ = &ds;'),
    ("scheduler records a tenant without fencing",
     PC, "pub fn set_cpu_tenant(t: u64) {\n", "pub fn set_cpu_tenant(t: u64) {\n    set_current_tenant(t);\n"),
    ("idle path clears the fenced-tenant word directly",
     PC, "pub fn need_resched_set(cpu: usize) {\n", "pub fn need_resched_set(cpu: usize) {\n    TENANT[cpu].store(NO_TENANT, Ordering::Release);\n"),
    ("kernel calls a raw barrier",
     KL, "    let tenant = hal::percpu::begin_session();\n",
     "    let tenant = hal::percpu::begin_session();\n    hal::mitigation::ibpb_barrier();\n"),
    ("untracked enter_tenant caller in kernel dispatch",
     "crates/kernel/src/linux_abi/tasks.rs", "pub fn ap_dispatch() {\n", "pub fn ap_dispatch() {\n    hal::mitigation::enter_tenant(2);\n"),
    ("untracked core claim outside the step fns",
     PC, "pub fn core_owner_of(cpu: usize) -> u64 {\n",
     "pub fn core_owner_of(cpu: usize) -> u64 {\n    let _ = core_claim(0, 1);\n"),
    ("raw store to the core word",
     PC, "pub fn core_waits() -> u64 {\n", "pub fn core_waits() -> u64 {\n    CORE_WORD[0].store(0, Ordering::Release);\n"),
    ("ring3_exit forgets the held claim (word never released)",
     PC, "            held,\n            want: NO_TENANT,", "            held: NO_TENANT,\n            want: NO_TENANT,"),
    ("word_step installs a word the step fn did not compute",
     PC, "        next.set(n);\n        nw\n", "        next.set(n);\n        nw.map(|_| 0)\n"),
    ("HELD written from the caller's tenant instead of the step state",
     PC, "    HELD[cpu].store(g.held, Ordering::Release);", "    HELD[cpu].store(want, Ordering::Release);"),
    ("gate_for skips the claim loop",
     PC, "        g = word_step(w, g);\n", "        g = crate::coresched::gate_fenced(g);\n"),
    ("a gate entry point mints its own claim state",
     PC, "pub fn ring3_resume() -> Gated {\n    let cpu = cpu_id();\n",
     "pub fn ring3_resume() -> Gated {\n    let cpu = cpu_id();\n    let _ = crate::coresched::GateCpu { held: 1, want: 1, ph: crate::coresched::Ph::Ready };\n"),
    ("second BarrierHw impl bypasses the reviewed glue",
     MIT, "struct Hw;\n", "struct Hw;\nstruct Nop;\nimpl switch_fence::BarrierHw for Nop { fn ibpb(&mut self) {} fn l1d(&mut self) {} fn verw(&mut self) {} }\n"),
    ("ungated tenant CR3 switch path gets a caller",
     "crates/hal/src/syscall.rs", "    fn run_user(", "    fn _bypass() { crate::paging::switch_tenant_pml4(0, Default::default()); }\n    fn run_user("),
]


def main():
    srcs = {f: (ROOT / f).read_text() for f in files()}
    srcs = {f: s for f, s in srcs.items() if not ghost_only(s)}
    errs = check(srcs)
    for e in errs:
        print(f"[switch-barriers] FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print("[switch-barriers] every cross-tenant switch fences through Verus enter_on; "
          "every core claim/release is a proved gate_word_step")
    if "--mutants" in sys.argv:
        bad = killed = 0
        for what, f, old, new in MUTANTS:
            if srcs.get(f, "").count(old) != 1:
                print(f"[switch-barriers] FAIL mutant '{what}': pattern not found exactly once in {f}", file=sys.stderr)
                bad = 1
                continue
            mut = dict(srcs)
            mut[f] = srcs[f].replace(old, new)
            if check(mut):
                killed += 1
                print(f"[switch-barriers] killed mutant: {what}")
            else:
                print(f"[switch-barriers] FAIL mutant survived: {what}", file=sys.stderr)
                bad = 1
        print(f"[switch-barriers] {killed}/{len(MUTANTS)} mutants killed")
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
