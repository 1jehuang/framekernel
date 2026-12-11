#!/usr/bin/env python3
"""Structural every-path check: no syscall that takes a pid reaches another
tenant's process (P1.3, `ownership::may_reach`).

Every Linux x86_64 syscall whose arguments name a pid is listed in PID_NRS.
For each one the kernel either has no `SYS_*` constant with that number (the
dispatcher falls through to ENOSYS), or the constant is classified here and
its handler has the required shape:

* self:     the answer is computed by a function taking an
            `ownership::OwnTarget` token, minted only by the Verus-proved
            `reach::own_target` (pid 0, own pid or own vpid); else ESRCH.
* constant: the pid argument is never read, so the result is the same for
            every pid (cannot probe another tenant).
* kill:     single targets go through `tasks::kill_other` and `resolve_vpid`;
            group delivery selects same-namespace PGID members. Both use
            `signal_real_pid`, which checks `may_reach` before it
            touches a parked or running task, and `may_reach_zombie` before
            it reports a zombie (`ownership.rs`, Kani-proved).
* wait:     `prepare_wait` reaps/reports only through an `ownership::Child`
            token, minted only by `reach::child` (parent == caller).
* group:    `signal_group` delivers only to `Reached` tokens minted by
            `reach::reach_group_member` (same namespace and PGID).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ABI = "crates/kernel/src/linux_abi.rs"
TASKS = "crates/kernel/src/linux_abi/tasks.rs"
OWN = "crates/kernel/src/ownership.rs"
REACH = None  # mutant override of reach.rs text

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
            if c == "SYS_SETPGID" and not re.search(r"None => -crate::proc::ESRCH,\s*Some\(t\) if pgid == 0 \|\| pgid == self\.vpid => \{\s*tasks::set_own_group\(self, t,", h):
                errs.append("setpgid: change the caller group only with the OwnTarget token")
            if not re.search(r"crate::ownership::own_target\((?!0,)[^)]*, self\.v?pid, self\.vpid\)", h) \
                    or not re.search(r"-crate::proc::ESRCH|-3; // ESRCH|-ESRCH", h):
                errs.append(f"{c}: self-only handler must mint ownership::own_target from self ids and return ESRCH otherwise")
            if c == "SYS_PRLIMIT64" and "self.prlimit_own(t, " not in h:
                errs.append("prlimit64: limits must be read/written only via prlimit_own(OwnTarget)")
            if c in ("SYS_GETPGID", "SYS_GETSID") and "Some(t) => self.own_ids(t, " not in h:
                errs.append(f"{c}: answer must come from own_ids(OwnTarget)")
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
            if "let (n, t) = match self.cap_header(" not in h or "self.own_caps(t)" not in h \
                    or not re.search(r"let Some\(t\) = crate::ownership::own_target\(pid as i64, self\.pid, self\.vpid\) else \{\s*return Err\(-1", ch):
                errs.append(f"{c}: must reject every non-self header pid with constant EPERM via cap_header")
        elif cls == "kill":
            if "queue_self_signal" not in a and "sys_rt_sigqueueinfo" not in a:
                errs.append(f"{c}: dispatch must go to queue_self_signal / sys_rt_sigqueueinfo")
    # OwnTarget-gated effects: the self state behind each self-only handler
    # is reachable only through a token parameter.
    for fn, sig in (("prlimit_own", "_t: crate::ownership::OwnTarget"), ("own_ids", "_t: crate::ownership::OwnTarget"),
                    ("own_caps", "_t: crate::ownership::OwnTarget")):
        b = fn_body(abi, fn, errs)
        if sig not in b[: b.find("{")]:
            errs.append(f"{fn}: must take an OwnTarget token")
    so = fn_body(tasks, "set_own_group", errs)
    if "_t: crate::ownership::OwnTarget" not in so[: so.find("{")]:
        errs.append("set_own_group: must take an OwnTarget token")
    oc = fn_body(abi, "own_caps", errs)
    if "&mut self.caps" not in oc:
        errs.append("own_caps: must return the caller's caps")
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
    # Call-site completeness: every signal sender goes through the checked
    # target. queue_self_signal posts only the (sig, tid) that signal_target
    # returned, and is the only syscall-driven post_signal with a caller
    # supplied signal.
    st = qs.find("let Some((sig, tid)) = signal_target(proc, args) else {\n        return 0;")
    ps = qs.find("proc.post_signal(sig, tid);")
    if st < 0 or ps < st or qs.count("post_signal(") != 1:
        errs.append("queue_self_signal: must post exactly the signal_target result")
    for fn in ("sys_rt_sigqueueinfo",):
        if "post_signal(" in fn_body(abi, fn, errs):
            errs.append(f"{fn}: must not post signals directly (route via queue_self_signal)")
    rq = fn_body(abi, "sys_rt_sigqueueinfo", errs)
    if not re.search(r"nr: SYS_KILL,\s*a1: tgid as u64,\s*a2: sig,", rq) \
            or "let r = queue_self_signal(self, &kill);" not in rq \
            or not re.search(r"if !me \{\s*return if tgid <= 0", rq) \
            or "if r == 0 && sig != 0 && self.sig_pending != pending_before {" not in rq:
        errs.append("rt_sigqueueinfo: self path must be kill(tgid) through queue_self_signal; others rejected")
    # Other-process senders: kill and rt_sigqueueinfo each reach kill_other.
    for pat in (r"if args\.a1 as i64 != me && args\.a1 as i64 != vme && \(0\.\.=64\)\.contains\(&args\.a2\) \{\s*if let Some\(r\) = tasks::kill_other\(args\.a1 as i64, args\.a2\)",
                r"tasks::kill_other\(target, args\.a2\)\.unwrap_or\(-crate::proc::ESRCH\)"):
        if not re.search(pat, abi):
            errs.append("kill/rt_sigqueueinfo: other-process path must call tasks::kill_other")
    # Every other post_signal in the syscall layer is kernel-generated with a
    # constant signal to the caller itself (SIGPIPE, SIGALRM) or in tests.
    body = abi[: abi.find("\nmod tests {")] if "\nmod tests {" in abi else abi
    for m in re.finditer(r"post_signal\(([^)]*)\)", body):
        if m.group(1) not in ("sig, tid", "SIGPIPE, Some(self.active_tid", "SIGALRM, None", "&mut self, sig: u64, tid: Option<u64>"):
            errs.append(f"post_signal({m.group(1)}): unchecked signal-delivery call site")
    # Unimplemented senders must stay ENOSYS (no constant, so no dispatch).
    for name in ("SYS_RT_TGSIGQUEUEINFO", "SYS_PIDFD_SEND_SIGNAL", "SYS_PIDFD_OPEN"):
        if re.search(r"\b" + name + r"\b", abi):
            errs.append(f"{name}: new signal sender must be classified and routed through self_signal_target/kill_other")
    single = fn_body(tasks, "kill_other", errs)
    if not re.search(r"let pid = resolve_vpid\(&s, cur.task.ns, pid\);\s*signal_real_pid\(cur, &mut s, pid, sig\)", single):
        errs.append("kill_other: must resolve a namespace-visible PID before delivery")
    group = fn_body(tasks, "signal_group", errs)
    if group.count("crate::ownership::reach_group_member(us, them, ") != 2 \
            or "signal_reached(cur, s, t, running, sig)" not in group \
            or re.search(r"signal_real_pid|post_signal|s\.doom\[|kill_parked", group) \
            or not re.search(r"let us = crate::ownership::Owner \{\s*pid: cur\.pid,\s*ns,\s*parent: cur\.task\.parent,", group) \
            or "let ns = cur.task.ns;" not in group:
        errs.append("signal_group: deliver only to Reached tokens from reach_group_member with the caller's identity")
    # Typed admission (replaces the old lookup-then-may_reach regex): every
    # side effect on another process lives in signal_reached, whose target is
    # an ownership::Reached token (private field, minted only by the
    # Verus-proved reach::reach). The lint pins only that the effects stay
    # behind the token: rustc enforces the token itself.
    ko = fn_body(tasks, "signal_real_pid", errs)
    sr = fn_body(tasks, "signal_reached", errs)
    sig_line = sr[: sr.find("{")]
    if "t: crate::ownership::Reached" not in sig_line or "i64," in sig_line.replace(") -> i64", ""):
        errs.append("signal_reached: target must be a Reached token, no raw pid parameter")
    if not re.search(r"\{\s*let pid = t\.pid\(\);", sr) or sr.count("t.pid()") != 1:
        errs.append("signal_reached: the target pid must come only from the token")
    for pat in (r"s\.doom\[", r"mail\.post_signal", r"\.sigact", r"parked\.get_mut", r"kill_parked\(", r"post_signal\("):
        if re.search(pat, ko):
            errs.append(f"signal_real_pid: `{pat}` outside signal_reached bypasses the Reached token")
    if ko.count("crate::ownership::reach(us, them)") != 2:
        errs.append("signal_real_pid: running and parked targets must each be admitted by ownership::reach")
    rs = (ROOT / "crates/kernel/src/reach.rs").read_text() if REACH is None else REACH
    if not re.search(r"pub struct Reached \{\s*pid: i64,\s*\}", rs) or rs.count("Reached { pid") != 1:
        errs.append("reach.rs: Reached must keep a private field and a single constructor in reach()")
    if not re.search(r"pub struct OwnTarget \{\s*_own: \(\),\s*\}", rs) or rs.count("OwnTarget { _own") != 1:
        errs.append("reach.rs: OwnTarget must keep a private field and a single constructor in own_target()")
    if not re.search(r"pub struct Child \{\s*parent: i64,\s*pid: i64,\s*\}", rs) or rs.count("Child { parent") != 1:
        errs.append("reach.rs: Child must keep private fields and a single constructor in child()")
    zb = ko.find("s.zombies")
    if zb >= 0 and "may_reach_zombie(" not in ko[zb: zb + 200]:
        errs.append("kill_other: zombie lookup must be filtered by may_reach_zombie")
    pw = fn_body(tasks, "prepare_wait", errs)
    predicates = (".find_map(|z| crate::ownership::child(me, z.0, z.1))",
                  ".find_map(|p| crate::ownership::child(me, p.proc.task.parent, p.proc.pid))",
                  ".find_map(|e| crate::ownership::child(me, e.1, e.0))",
                  "reap_child(s, proc, c, ", "let me = proc.pid;")
    if not all(p in pw for p in predicates) or re.search(r"zombies\.remove|zombies\[|last_child_status = Some", pw):
        errs.append("prepare_wait: must reap/report only the caller's children via a Child token")
    rc = fn_body(tasks, "reap_child", errs)
    if "c: crate::ownership::Child" not in rc[: rc.find("{")] or ".position(|z| z.0 == c.parent() && z.1 == c.pid())" not in rc:
        errs.append("reap_child: must locate the zombie solely by its Child token")
    if tasks.count("zombies.remove(") != rc.count("zombies.remove("):
        errs.append("zombies may be removed only in reap_child (behind a Child token)")
    return errs


MUTANTS = [
    (TASKS, "child(me, p.proc.task.parent, p.proc.pid)", "child(me, me, p.proc.pid)", "parked wait mints Child for any task"),
    (TASKS, "child(me, e.1, e.0)", "child(me, me, e.0)", "running wait mints Child for any task"),
    (TASKS, "child(me, z.0, z.1)", "child(z.0, z.0, z.1)", "wait mints Child for a foreign zombie"),
    (TASKS, "reach_group_member(us, them, p.proc.task.pgid, group)", "reach(us, them)", "PGID hits parked peer namespace"),
    (TASKS, "reach_group_member(us, them, pgid, group)", "reach(us, them)", "PGID hits running peer namespace"),
    (TASKS, "            ok |= signal_reached(cur, s, t, running, sig) == 0;", "            ok |= signal_real_pid(cur, s, t.pid(), sig) == Some(0);", "group delivery leaves the typed token path"),
    (TASKS, "            reap_child(s, proc, c, nr == SYS_WAITID && args.a4 & WNOWAIT != 0);", "            let _ = c;\n            s.zombies.remove(0);", "wait reaps outside reap_child"),
    (TASKS, ".position(|z| z.0 == c.parent() && z.1 == c.pid())", ".position(|z| z.1 == vwant_any)", "reap_child locates a zombie not by its token"),
    (TASKS, "    _t: crate::ownership::OwnTarget,\n    pgid: i64,", "    pgid: i64,", "set_own_group without OwnTarget"),
    (ABI, "own_target(pid, self.vpid, self.vpid)", "own_target(0, self.vpid, self.vpid)", "setpgid changes group on foreign pid request"),
    (ABI, "    fn own_caps(&mut self, _t: crate::ownership::OwnTarget)", "    fn own_caps(&mut self)", "caps reachable without OwnTarget"),
    (TASKS, "z.1 == pid && crate::ownership::may_reach_zombie(us, pid, z.0, task_ns(s, z.0))", "z.1 == pid", "kill probes any zombie"),
    (TASKS, "    let Some(t) = crate::ownership::reach(us, them) else {\n        return Some(-crate::proc::ESRCH);\n    };\n    Some(signal_reached(cur, s, t, None, sig))", "    s.parked.get_mut(&pid).expect(\"x\").proc.post_signal(sig, None);\n    Some(0)", "kill delivers to a parked task without a Reached token"),
    (TASKS, "    let pid = t.pid();\n    if let Some(c) = running {", "    let pid = cur.task.parent;\n    if let Some(c) = running {", "signal_reached targets a pid not from the token"),
    (TASKS, "    t: crate::ownership::Reached,\n    running", "    t: crate::ownership::Reached,\n    victim: i64,\n    running", "signal_reached gains a raw pid parameter"),
    (TASKS, "            return Some(signal_reached(cur, s, t, Some(c), sig));", "            s.doom[c] = Some(pid);\n            return Some(signal_reached(cur, s, t, Some(c), sig));", "running kill dooms outside signal_reached"),
    (ABI, "own_target(arg, self.vpid, self.vpid) {", "own_target(0, self.vpid, self.vpid) {", "getpgid answers for any pid"),
    (ABI, "own_target(arg, self.pid, self.vpid) else {", "own_target(0, self.pid, self.vpid) else {", "prlimit64 on another pid"),
    (ABI, "own_target(pid as i64, self.pid, self.vpid)", "own_target(0, self.pid, self.vpid)", "capget reads another pid's caps"),
    (OWN, "if tgid != pid && tgid != vpid {", "if false {", "tgkill to a foreign tgid"),
    (OWN, "if !own_thread(tid.unwrap_or(active_tid)) {", "if false {", "tkill to a foreign tid"),
    (ABI, "(proc.pid, proc.vpid, proc.active_tid),", "(proc.pid, args.a1 as i64, proc.active_tid),", "self-signal ids taken from the request"),
    (ABI, "const SYS_CAPGET: u64 = 125;", "const SYS_CAPGET: u64 = 125;\nconst SYS_PIDFD_OPEN: u64 = 434;", "unclassified pid syscall"),
    (ABI, "    let Some((sig, tid)) = signal_target(proc, args) else {\n        return 0;\n    };", "    let (sig, tid) = (args.a2, None);", "queue_self_signal bypasses signal_target"),
    (ABI, "        let r = queue_self_signal(self, &kill);", "        self.post_signal(sig, None);\n        let r = 0;", "rt_sigqueueinfo posts without queue_self_signal"),
    (ABI, "                tasks::kill_other(target, args.a2).unwrap_or(-crate::proc::ESRCH)", "                { cur_proc().lock().as_mut().map(|p| p.post_signal(args.a2, None)); 0 }", "rt_sigqueueinfo to another pid bypasses kill_other"),
    (ABI, "            if let Some(r) = tasks::kill_other(args.a1 as i64, args.a2) {", "            if let Some(r) = Some(0) {", "kill to another pid bypasses kill_other"),
    (ABI, "        if !me {\n            return if tgid <= 0", "        if false {\n            return if tgid <= 0", "rt_sigqueueinfo self path accepts any tgid"),
    (ABI, "        self.post_signal(SIGPIPE, Some(self.active_tid));", "        self.post_signal(SIGPIPE, Some(self.active_tid));\n        self.post_signal(self.active_tid, None);", "new unchecked post_signal call site"),
    (ABI, "const SYS_CAPGET: u64 = 125;", "const SYS_CAPGET: u64 = 125;\nconst SYS_RT_TGSIGQUEUEINFO: u64 = 297;", "rt_tgsigqueueinfo added unrouted"),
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
