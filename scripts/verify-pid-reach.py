#!/usr/bin/env python3
"""Structural every-path check: no syscall that takes a pid reaches another
tenant's process (P1.3, `ownership::may_reach`).

Every Linux x86_64 syscall whose arguments name a pid is listed in PID_NRS.
For each one the kernel either has no `SYS_*` constant with that number (the
dispatcher falls through to ENOSYS), or the constant is classified here and
its handler has the required shape:

* self:     the pid is compared with the caller's own pid/vpid (0 = self)
            and anything else is ESRCH.
* constant: the pid argument is never read, so the result is the same for
            every pid (cannot probe another tenant).
* kill:     single targets go through `tasks::kill_other` and `resolve_vpid`;
            group delivery selects same-namespace PGID members. Both use
            `signal_real_pid`, which checks `may_reach` before it
            touches a parked or running task, and `may_reach_zombie` before
            it reports a zombie (`ownership.rs`, Kani-proved).
* wait:     `prepare_wait` matches only zombies/live tasks whose parent is
            the caller (`z.0 == me`, `parent == me`).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ABI = "crates/kernel/src/linux_abi.rs"
TASKS = "crates/kernel/src/linux_abi/tasks.rs"
OWN = "crates/kernel/src/ownership.rs"

# Linux x86_64 syscalls taking a pid/tgid/tid argument.
PID_NRS = {
    61: "wait4", 62: "kill", 101: "ptrace", 109: "setpgid", 121: "getpgid",
    124: "getsid", 125: "capget", 126: "capset", 129: "rt_sigqueueinfo",
    140: "getpriority", 141: "setpriority", 142: "sched_setparam",
    143: "sched_getparam", 144: "sched_setscheduler", 145: "sched_getscheduler",
    148: "sched_rr_get_interval", 200: "tkill", 203: "sched_setaffinity",
    204: "sched_getaffinity", 234: "tgkill", 247: "waitid", 251: "ioprio_set",
    252: "ioprio_get", 256: "migrate_pages", 274: "get_robust_list",
    279: "move_pages", 297: "rt_tgsigqueueinfo", 302: "prlimit64",
    308: "setns", 310: "process_vm_readv", 311: "process_vm_writev",
    312: "kcmp", 314: "sched_setattr", 315: "sched_getattr",
    424: "pidfd_send_signal", 434: "pidfd_open", 438: "pidfd_getfd",
    440: "process_madvise",
}

CLASS = {
    "SYS_KILL": "kill", "SYS_TKILL": "kill", "SYS_TGKILL": "kill",
    "SYS_RT_SIGQUEUEINFO": "kill", "SYS_WAIT4": "wait", "SYS_WAITID": "wait",
    "SYS_GETPGID": "self", "SYS_GETSID": "self", "SYS_PRLIMIT64": "self",
    "SYS_SETPGID": "self", "SYS_SCHED_GETAFFINITY": "constant",
    "SYS_CAPGET": "caphdr", "SYS_CAPSET": "caphdr",
}


def fn_body(src, name, errs):
    m = re.search(r"\bfn " + re.escape(name) + r"\b[^{]*\{", src)
    if not m:
        errs.append(f"fn {name} not found")
        return ""
    i, depth = m.end(), 1
    while depth and i < len(src):
        depth += src[i] == "{"
        depth -= src[i] == "}"
        i += 1
    return src[m.start():i]


def arm(abi, const, errs):
    m = re.search(r"\n\s*(?:SYS_\w+\s*\|\s*)*" + const + r"\b(?:\s*\|\s*SYS_\w+)*\s*=>\s*", abi)
    if not m:
        errs.append(f"{const}: no dispatch arm")
        return ""
    rest = abi[m.end():]
    if rest.startswith("{"):
        i, depth = 1, 1
        while depth:
            depth += rest[i] == "{"
            depth -= rest[i] == "}"
            i += 1
        return rest[:i]
    return rest[: rest.index("\n")]


def check(abi, tasks, own):
    errs = []
    consts = {int(v): k for k, v in re.findall(r"^const (SYS_\w+): u64 = (\d+);", abi, re.M)}
    for nr, name in sorted(PID_NRS.items()):
        c = consts.get(nr)
        if c and c not in CLASS:
            errs.append(f"{c} ({name}) takes a pid but is unclassified: add it to CLASS with a proof of shape")
    for c, cls in CLASS.items():
        if c not in consts.values():
            continue
        a = arm(abi, c, errs)
        if cls == "self":
            h = a
            m = re.search(r"self\.(sys_\w+)\(", a)
            if m:
                h = fn_body(abi, m.group(1), errs)
            if c == "SYS_SETPGID" and not re.search(r"pid != 0 && pid != self\.vpid \{\s*-crate::proc::ESRCH", h):
                errs.append("setpgid: reject every non-self pid before changing caller group")
            if not re.search(r"[!=]= self\.v?pid", h) or not re.search(r"-crate::proc::ESRCH|-3; // ESRCH|-ESRCH", h):
                errs.append(f"{c}: self-only handler must compare self.pid and return ESRCH otherwise")
        elif cls == "constant":
            m = re.search(r"self\.(sys_\w+)\(([^)]*)\)", a)
            if (m and "args.a1" in m.group(2)) or (not m and "args.a1" in a):
                errs.append(f"{c}: constant handler must not read the pid argument (args.a1)")
        elif cls == "caphdr":
            # The header pid is checked in cap_header: any pid but self is a
            # constant EPERM (same answer whether or not it exists).
            m = re.search(r"self\.(sys_\w+)\(", a)
            h = fn_body(abi, m.group(1), errs) if m else ""
            ch = fn_body(abi, "cap_header", errs)
            if "self.cap_header(" not in h or not re.search(r"pid != 0 && pid as i64 != self\.pid && pid as i64 != self\.vpid \{\s*return Err\(-1", ch):
                errs.append(f"{c}: must reject every non-self header pid with constant EPERM via cap_header")
        elif cls == "kill":
            if "queue_self_signal" not in a and "sys_rt_sigqueueinfo" not in a:
                errs.append(f"{c}: dispatch must go to queue_self_signal / sys_rt_sigqueueinfo")
    # kill family: other-process targets only through tasks::kill_other.
    if len(re.findall(r"tasks::kill_other\(", abi)) < 2:
        errs.append("kill/rt_sigqueueinfo to another pid must route through tasks::kill_other")
    sig = fn_body(abi, "signal_target", errs)
    # The self-routing core lives in ownership.rs (Kani:
    # prove_self_signal_only_reaches_own_threads); signal_target must hand it
    # the caller's own ids and thread set, and the core must reject others.
    if not re.search(r"crate::ownership::self_signal_target\(\s*args\.nr,\s*\(args\.a1, args\.a2, args\.a3\),\s*"
                     r"\(proc\.pid, proc\.vpid, proc\.active_tid\),\s*\|t\| proc\.thread_blocked\(t\)\.is_some\(\),\s*\)", sig):
        errs.append("signal_target: must delegate to ownership::self_signal_target with the caller's ids")
    core = fn_body(own, "self_signal_target", errs)
    if ("if !(target == 0 || target as i64 == pid || target as i64 == vpid) {\n                return None;" not in core
            or "if tgid != pid && tgid != vpid {\n                return None;" not in core
            or "if !own_thread(tid.unwrap_or(active_tid)) {\n        return None;" not in core):
        errs.append("signal_target: must only accept targets equal to the caller")
    qs = fn_body(abi, "queue_self_signal", errs)
    if "thread_blocked(t).is_none()" not in qs:
        errs.append("queue_self_signal: tid must be one of the caller's own threads")
    single = fn_body(tasks, "kill_other", errs)
    if not re.search(r"let pid = resolve_vpid\(&s, cur.task.ns, pid\);\s*signal_real_pid\(cur, &mut s, pid, sig\)", single):
        errs.append("kill_other: must resolve a namespace-visible PID before delivery")
    group = fn_body(tasks, "signal_group", errs)
    for guard in ("p.proc.task.ns == ns && p.proc.task.pgid == group", "pid != cur.pid && n == ns && pgid == group", "signal_real_pid(cur, s, pid, sig)"):
        if guard not in group:
            errs.append("signal_group: missing same-namespace membership or checked delivery: " + guard)
    ko = fn_body(tasks, "signal_real_pid", errs)
    reach = [x.start() for x in re.finditer(r"ownership::may_reach\(", ko)]
    # Each lookup of the target (on another CPU, or parked) must be followed
    # by may_reach before any use of that target.
    looks = [x.start() for x in re.finditer(r"running_elsewhere\(|s\.parked\.get\(&pid\)", ko)]
    for pat in (r"s\.doom\[", r"remote_sig\.entry", r"\.proc\s*\n?\s*\.sigact", r"s\.parked\.get_mut"):
        for x in re.finditer(pat, ko):
            a = max([l for l in looks if l < x.start()], default=-1)
            if a < 0 or not any(a < p < x.start() for p in reach):
                errs.append(f"kill_other: `{pat}` reachable without resolve_vpid + may_reach before it")
    zb = ko.find("s.zombies")
    if zb >= 0 and "may_reach_zombie(" not in ko[zb: zb + 200]:
        errs.append("kill_other: zombie lookup must be filtered by may_reach_zombie")
    pw = fn_body(tasks, "prepare_wait", errs)
    predicates = (".position(|z| z.0 == me && (matches(z.1) || z.3 == vwant))",
                  ".any(|p| p.proc.task.parent == me && matches(p.proc.pid))",
                  ".any(|e| e.1 == me && matches(e.0))")
    if not all(p in pw for p in predicates):
        errs.append("prepare_wait: must match only the caller's own children")
    return errs


MUTANTS = [
    (TASKS, "parent == me && matches(p.proc.pid)", "parent == me || matches(p.proc.pid)", "parked wait weakens ownership"),
    (TASKS, "e.1 == me && matches(e.0)", "e.1 == me || matches(e.0)", "running wait weakens ownership"),
    (TASKS, "z.0 == me && (matches(z.1) || z.3 == vwant)", "(z.0 == me && matches(z.1)) || z.3 == vwant", "virtual zombie pid skips parent check"),
    (TASKS, "p.proc.task.ns == ns && p.proc.task.pgid == group", "p.proc.task.pgid == group", "PGID hits parked peer namespace"),
    (TASKS, "pid != cur.pid && n == ns && pgid == group", "pid != cur.pid && pgid == group", "PGID hits running peer namespace"),
    (ABI, "pid != 0 && pid != self.vpid {", "false {", "setpgid changes group on foreign pid request"),
    (TASKS, "z.1 == pid && crate::ownership::may_reach_zombie(us, pid, z.0, task_ns(s, z.0))", "z.1 == pid", "kill probes any zombie"),
    (TASKS, "if !crate::ownership::may_reach(owner(cur), owner(&p.proc)) {", "if false {", "kill skips may_reach on parked task"),
    (TASKS, ".position(|z| z.0 == me &&", ".position(|z| true &&", "wait reaps a foreign zombie"),
    (ABI, "if args.a1 == 0 || args.a1 == self.vpid as u64 {", "if true {", "getpgid answers for any pid"),
    (ABI, "if pid != 0 && pid != self.pid as u64 && pid != self.vpid as u64 {", "if false {", "prlimit64 on another pid"),
    (ABI, "if pid != 0 && pid as i64 != self.pid && pid as i64 != self.vpid {", "if false {", "capget reads another pid's caps"),
    (OWN, "if tgid != pid && tgid != vpid {", "if false {", "tgkill to a foreign tgid"),
    (OWN, "if !own_thread(tid.unwrap_or(active_tid)) {", "if false {", "tkill to a foreign tid"),
    (ABI, "(proc.pid, proc.vpid, proc.active_tid),", "(proc.pid, args.a1 as i64, proc.active_tid),", "self-signal ids taken from the request"),
    (ABI, "const SYS_CAPGET: u64 = 125;", "const SYS_CAPGET: u64 = 125;\nconst SYS_PIDFD_OPEN: u64 = 434;", "unclassified pid syscall"),
]


def main():
    abi, tasks, own = (ROOT / ABI).read_text(), (ROOT / TASKS).read_text(), (ROOT / OWN).read_text()
    errs = check(abi, tasks, own)
    for e in errs:
        print(f"[pid-reach] FAIL {e}")
    if errs:
        return 1
    print(f"[pid-reach] OK: {len(PID_NRS)} pid-taking syscalls classified")
    if "--mutants" in sys.argv:
        src = {ABI: abi, TASKS: tasks, OWN: own}
        for f, old, new, why in MUTANTS:
            if src[f].count(old) != 1:
                print(f"[pid-reach] mutant anchor missing: {why}")
                return 1
            m = dict(src)
            m[f] = m[f].replace(old, new)
            if not check(m[ABI], m[TASKS], m[OWN]):
                print(f"[pid-reach] SURVIVED mutant: {why}")
                return 1
            print(f"[pid-reach] killed mutant: {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
