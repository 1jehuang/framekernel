#!/usr/bin/env python3
"""Structural every-path check for `pids` release (P1.4, all callers).

Verus `crates/kernel/verus/pids_flow.rs` proves `lemma_history_conserves`:
for any history of one process (clones, thread exits, execs, exit/kill,
reap) using the `pids_flow` release amounts, the ledger never underflows and
releases equal charges once the zombie is reaped. This lint ties every
production call site to that model:

* every `pids.threads_gone(` takes `extra_threads(..)` (exec, exit, fatal
  kill: `Ev::Exec`/`Ev::Exit`) or `pids_flow::thread_exit(..)` (one site,
  `thread_exited`), and `extra_threads` is `pids_flow::extra` of the
  thread-table length;
* `thread_exited` is called once, with `threads.remove(&dead).is_some()`,
  inside the `runnable.pop_front()` branch (another thread is runnable, the
  `enabled` guard `len >= 2 || !removed` of `Ev::ThreadExit`);
* the thread table loses entries only there (`threads.threads.remove(`
  appears once) and gains them only right after `charge_thread_id()`;
* `pids.reap()` appears exactly twice: after `s.zombies.remove(` (wait) and
  under `if autoreap` in `push_zombie` (`Ev::Reap`, once per zombie);
* thaw charges `extra_threads` per restored process (`held`);
* no other release API (`uncharge_pids`, `abort_spawn` outside
  `TaskLedger::attempt`) is used.

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TASKS = "crates/kernel/src/linux_abi/tasks.rs"
ABI = "crates/kernel/src/linux_abi.rs"
SNAP = "crates/kernel/src/linux_abi/tasks/live_snapshot.rs"
SRC = "crates/kernel/src"


def strip_tests(s):
    """Drop `#[cfg(test)] mod ... { ... }` blocks (brace matched)."""
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{", s):
        if m.start() < i:
            continue
        out.append(s[i:m.start()])
        d, j = 1, m.end()
        while d and j < len(s):
            d += {"{": 1, "}": -1}.get(s[j], 0)
            j += 1
        i = j
    out.append(s[i:])
    return "".join(out)


def check(files):
    errs = []
    t = strip_tests(files[TASKS])
    a = strip_tests(files[ABI])
    sn = strip_tests(files[SNAP])

    if not re.search(r"fn extra_threads\(p: &ProcessContext\) -> u64 \{\s*crate::pids_flow::extra\(p\.threads\.threads\.len\(\) as u64\)\s*\}", t):
        errs.append("extra_threads is not pids_flow::extra(thread-table len)")

    gone = re.findall(r"pids\.threads_gone\(([^;]*)\);", t)
    extra = [g for g in gone if re.fullmatch(r"extra_threads\(&\w+(\.proc)?\)", g)]
    texit = [g for g in gone if g == "crate::pids_flow::thread_exit(removed)"]
    if len(texit) != 1 or len(extra) + len(texit) != len(gone):
        errs.append(f"threads_gone with an amount not from pids_flow: {gone}")
    if len(extra) != 3:
        errs.append(f"expected 3 extra_threads releases (exec, exit, kill), found {len(extra)}")
    if not re.search(r"fn thread_exited\(removed: bool\) \{\s*SCHED\.lock\(\)\.pids\.threads_gone\(crate::pids_flow::thread_exit\(removed\)\);\s*\}", t):
        errs.append("thread_exited is not the single thread_exit release")

    for name, s in files.items():
        if name.startswith(SRC) and name != "crates/kernel/src/quota.rs":
            body = strip_tests(s)
            if "uncharge_pids" in body:
                errs.append(f"{name}: uncharge_pids bypasses pids_flow")
            if "threads.threads.remove(" in body and name != ABI:
                errs.append(f"{name}: thread-table entry removed without a pids release")
            if re.search(r"(pids|TaskLedger)\b[^;]*\.reap\(\)", body) and name != TASKS:
                errs.append(f"{name}: pids reap outside tasks.rs")
    calls = re.findall(r"tasks::thread_exited\(([^;]*)\);", a)
    if calls != ["proc.threads.threads.remove(&dead).is_some()"]:
        errs.append(f"thread_exited calls: {calls}")
    if a.count("threads.threads.remove(") != 1:
        errs.append("thread table entry removed outside thread_exited")
    ms = re.findall(r"if let Some\(next\) = proc\.runnable\.pop_front\(\) \{(.*?)return SyscallAction::SwitchThread", a, re.S)
    if not any("tasks::thread_exited(" in g for g in ms):
        errs.append("thread_exited is not guarded by another runnable thread")
    ins = [m.start() for m in re.finditer(r"threads\.spawn_thread_as\(", a)]
    for i in ins:
        if "tasks::charge_thread_id()" not in a[max(0, i - 600):i]:
            errs.append("thread-table insert not preceded by charge_thread_id")
    if not ins:
        errs.append("no CLONE_THREAD insert found")

    reaps = [m.start() for m in re.finditer(r"s\.pids\.reap\(\);", t)]
    if len(reaps) != 2:
        errs.append(f"expected 2 pids.reap sites, found {len(reaps)}")
    else:
        if "s.zombies.remove(" not in t[max(0, reaps[0] - 200):reaps[0]] and \
           "s.zombies.remove(" not in t[max(0, reaps[1] - 200):reaps[1]]:
            errs.append("wait reap not paired with zombies.remove")
        if not any(re.search(r"if autoreap \{\s*$", t[max(0, r - 60):r]) for r in reaps):
            errs.append("autoreap release not under `if autoreap`")
    if "abort_spawn(" in t or "abort_spawn(" in a:
        errs.append("abort_spawn outside TaskLedger::attempt")

    if not re.search(r"let ntasks = 1\s*\+ snap\.members\.len\(\) as u64\s*\+ snap\.zombies\.len\(\) as u64\s*\+ extra_threads\(&snap\.proc\)\s*\+ snap\s*\.members\s*\.iter\(\)\s*\.map\(\|m\| extra_threads\(&m\.proc\)\)", sn):
        errs.append("thaw does not charge held(len) per restored process")
    return errs


def load():
    files = {}
    for p in (ROOT / SRC).rglob("*.rs"):
        files[str(p.relative_to(ROOT))] = p.read_text()
    return files


MUTANTS = [
    (TASKS, "crate::pids_flow::extra(p.threads.threads.len() as u64)", "p.threads.threads.len() as u64", "exit releases the main task too"),
    (TASKS, "threads_gone(crate::pids_flow::thread_exit(removed))", "threads_gone(1)", "thread exit releases unconditionally"),
    (TASKS, "s.pids.threads_gone(extra_threads(&dead));", "", "exit leaks the extra threads' charge"),
    (TASKS, "s.pids.threads_gone(extra_threads(&old));", "s.pids.threads_gone(extra_threads(&old) + 1);", "exec over-releases"),
    (TASKS, "        s.pids.reap();\n        s.mailbox.retain(|e| e.0 != z.1);\n    } else {", "        s.mailbox.retain(|e| e.0 != z.1);\n    } else {", "auto-reaped zombie never released"),
    (TASKS, "        let z = s.zombies.remove(i);\n", "        let z = s.zombies.remove(i);\n        s.pids.reap();\n", "wait reaps twice"),
    (ABI, "tasks::thread_exited(proc.threads.threads.remove(&dead).is_some());", "tasks::thread_exited(true);", "thread exit released without removing the entry"),
    (ABI, "tasks::charge_thread_id()", "Ok::<i64, i64>(0)", "clone inserts a thread without charging it"),
    (ABI, "            let tid = match tasks::charge_thread_id() {\n                Ok(t) => t as u64,\n                Err(e) => return e,", "            let tid = match Ok::<i64, i64>(0) {\n                Ok(t) => t as u64,\n                Err(e) => return e,", "stackless CLONE_THREAD inserts an uncharged entry (pids.max bypass)"),
    (SNAP, "+ extra_threads(&snap.proc)", "", "thaw under-charges the root's threads"),
    ("crates/kernel/src/proc.rs", "\n", "\nfn _m(s: &mut crate::quota::TaskLedger) { s.reap(); }\n", "reap from another module"),
]


def main():
    files = load()
    errs = check(files)
    for e in errs:
        print(f"[pids-flow] FAIL {e}")
    if errs:
        return 1
    print("[pids-flow] OK: every pids release site uses the pids_flow amounts")
    if "--mutants" in sys.argv:
        bad = 0
        for f, old, new, what in MUTANTS:
            if files[f].count(old) < 1:
                print(f"[pids-flow] FAIL mutant pattern missing: {what}")
                bad = 1
                continue
            m = dict(files)
            m[f] = files[f].replace(old, new, 1)
            if check(m):
                print(f"[pids-flow] killed mutant: {what}")
            else:
                print(f"[pids-flow] FAIL mutant survived: {what}")
                bad = 1
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
