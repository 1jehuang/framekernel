#!/usr/bin/env python3
"""Call-site refinement lint (K-d BSP tick): the production BSP idle halt
programs exactly the LAPIC values Verus proves for `idle_timer::idle_halt`.

Verus (`crates/hal/verus/idle_timer.rs`, symbolic calibration) proves
`idle_halt(left_ns, cpm, vector, period)`: uncalibrated writes nothing, no
deadline masks the timer, a deadline arms an unmasked non-periodic one-shot
of >= 1 counts firing by the deadline, and every armed halt restores the
periodic tick. That covers production only if `trap::idle_until_deadline`
has no other route to the timer. Checked here:

* `x86_64::idle_until_deadline` calls `idle_halt` once, with the calibrated
  `LAPIC_PER_MS`, `LAPIC_TIMER_VECTOR` and `BSP_PERIOD`, and does not call
  `idle_timer_plan` / `lapic_arm` / `idle_lapic_arm` itself;
* its only LAPIC writes are, in order, `LVT_TIMER <- a.lvt`,
  `TIMER_INIT <- a.count` (before `hlt`) and `LVT_TIMER <- a.restore_lvt`,
  `TIMER_INIT <- a.restore_count` (after), each inside `if let Some(a) =
  halt.arm`; exactly one `sti; hlt`;
* `idle_halt` has no other production caller, and the public
  `trap::idle_until_deadline` reaches the halt only via that function;
* `LVT_TIMER`/`TIMER_INIT` are 0x320/0x380.

Syntactic lint, not a proof. `--mutants` re-runs on in-memory mutations,
each of which must FAIL.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRAP = "crates/hal/src/trap.rs"
IT = "crates/hal/src/idle_timer.rs"


def fn_body(src, header):
    i = src.find(header)
    if i < 0:
        return None
    j = src.index("{", i)
    depth = 0
    for k in range(j, len(src)):
        if src[k] == "{":
            depth += 1
        elif src[k] == "}":
            depth -= 1
            if depth == 0:
                return src[j : k + 1]
    return None


def strip_comments(s):
    return re.sub(r"//[^\n]*", "", s)


def check(files):
    errs = []
    trap = files[TRAP]
    it = files[IT]
    body = fn_body(trap, "pub(super) fn idle_until_deadline(left_ns: Option<u64>) -> bool")
    if body is None:
        return ["x86_64::idle_until_deadline not found"]
    b = strip_comments(body)
    flat = re.sub(r"\s+", "", b)
    if flat.count("idle_halt(") != 1:
        errs.append("idle_until_deadline must call idle_halt exactly once")
    if "idle_halt(left_ns,LAPIC_PER_MS.load(Ordering::Relaxed),LAPIC_TIMER_VECTORasu32,BSP_PERIOD.load(Ordering::Relaxed),)" not in flat:
        errs.append("idle_halt must get (left_ns, LAPIC_PER_MS, LAPIC_TIMER_VECTOR, BSP_PERIOD)")
    for f in (r"\bidle_timer_plan\b", r"\blapic_arm\(", r"\bidle_lapic_arm\b"):
        if re.search(f, b):
            errs.append(f"idle_until_deadline bypasses idle_halt via {f}")
    writes = re.findall(r"lapic::write\(\s*base\s*,\s*([^,]+?)\s*,\s*([^)]+?)\s*\)", b)
    want = [("LVT_TIMER", "a.lvt"), ("TIMER_INIT", "a.count"),
            ("LVT_TIMER", "a.restore_lvt"), ("TIMER_INIT", "a.restore_count")]
    if writes != want:
        errs.append(f"LAPIC writes {writes} != {want}")
    if len(re.findall(r"\bwrite\(", b)) != 4 or "write_volatile" in b:
        errs.append("unexpected extra MMIO write in idle_until_deadline")
    hlt = flat.find('"hlt"')
    if flat.count('"hlt"') != 1:
        errs.append("exactly one hlt expected")
    pre, post = flat[:hlt], flat[hlt:]
    if pre.count("ifletSome(a)=halt.arm{") != 1 or "a.lvt" not in pre or "a.restore" in pre:
        errs.append("arm writes must precede hlt under `if let Some(a) = halt.arm`")
    if post.count("ifletSome(a)=halt.arm{") != 1 or "a.restore_lvt" not in post:
        errs.append("restore writes must follow hlt under `if let Some(a) = halt.arm`")
    # Sole production caller of idle_halt.
    for path, src in files.items():
        s = strip_comments(src)
        if path == IT:
            s = s.split("#[cfg(kani)]")[0]
        n = len(re.findall(r"\bidle_halt\(", s))
        own = 1 if path == IT else 0  # its definition
        allowed = own + (1 if path == TRAP else 0)
        if n != allowed:
            errs.append(f"{path}: {n - own} idle_halt call(s), expected {allowed - own}")
    pub = fn_body(trap, "pub fn idle_until_deadline(left_ns: Option<u64>) -> bool")
    if pub is None or "x86_64::idle_until_deadline(left_ns)" not in pub:
        errs.append("public idle_until_deadline must dispatch to x86_64::idle_until_deadline")
    if "pub const LVT_TIMER: usize = 0x320;" not in it or "pub const TIMER_INIT: usize = 0x380;" not in it:
        errs.append("LVT_TIMER/TIMER_INIT register offsets changed")
    return errs


def load():
    files = {}
    for d in ("crates/hal/src", "crates/kernel/src"):
        for p in (ROOT / d).rglob("*.rs"):
            files[str(p.relative_to(ROOT))] = p.read_text()
    return files


MUTANTS = [
    (TRAP, "crate::lapic::write(base, TIMER_INIT, a.count);", "crate::lapic::write(base, TIMER_INIT, a.count.max(1) * 2);", "arm count not the proved one-shot"),
    (TRAP, "crate::lapic::write(base, LVT_TIMER, a.lvt);", "crate::lapic::write(base, LVT_TIMER, a.lvt | (1 << 17));", "periodic bit while idle"),
    (TRAP, "            crate::lapic::write(base, LVT_TIMER, a.restore_lvt);\n", "", "preempt tick not restored"),
    (TRAP, "LAPIC_PER_MS.load(Ordering::Relaxed),\n            LAPIC_TIMER_VECTOR", "0,\n            LAPIC_TIMER_VECTOR", "calibration ignored"),
    (TRAP, "let halt = idle_halt(", "let _p = crate::idle_timer::idle_timer_plan(left_ns, 1);\n        let halt = idle_halt(", "direct plan bypass"),
    (TRAP, "if let Some(a) = halt.arm {\n            crate::lapic::write(base, LVT_TIMER, a.lvt);", "if let Some(a) = crate::idle_timer::lapic_arm(IdleTimer::Off, 0x20, 1) {\n            crate::lapic::write(base, LVT_TIMER, a.lvt);", "arm from unproved lapic_arm call"),
    (TRAP, "        IDLE_ARMS[kind]", "        crate::lapic::write(base, 0x380, 0);\n        IDLE_ARMS[kind]", "extra raw timer write"),
    (TRAP, "if x86_64::idle_until_deadline(left_ns) {", "if false {", "public entry skips the proved arm"),
    ("crates/kernel/src/lib.rs", "\n", "\nfn _x() { let _ = hal::idle_timer::idle_halt(None, 1, 0x20, 1); }\n", "second idle_halt caller"),
    (IT, "pub const LVT_TIMER: usize = 0x320;", "pub const LVT_TIMER: usize = 0x330;", "wrong LVT register"),
]


def main():
    files = load()
    errs = check(files)
    if errs:
        for e in errs:
            print(f"[idle-arm] FAIL {e}")
        return 1
    print("[idle-arm] OK: BSP idle halt writes only Verus idle_halt values")
    if "--mutants" in sys.argv:
        bad = 0
        for path, old, new, what in MUTANTS:
            if old not in files[path]:
                print(f"[idle-arm] mutant pattern missing ({what})")
                bad = 1
                continue
            m = dict(files)
            m[path] = files[path].replace(old, new, 1)
            if check(m):
                print(f"[idle-arm] mutant killed: {what}")
            else:
                print(f"[idle-arm] mutant SURVIVED: {what}")
                bad = 1
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
