#!/usr/bin/env python3
"""Tenant destruction completeness: every per-tenant resource kind is released
when a tenant is destroyed (exit, cancel, OOM kill and crash all end every
session of the tenant), and the teardown audit would see it if it were not.

Tenant destruction in framekernel is ownership teardown: every per-tenant
resource is held by an object that dies with the tenant's processes (fd
table, address space, mount table, socket, ...) and that object holds an RAII
charge on an audited registry, or the resource lives in a global registry
whose entries are removed by a Drop impl or the exit/reap path. The QEMU
teardown audit (crates/kernel/src/lib.rs, "P1 tenant destruction") asserts
every audited registry is back to zero after every session ended. The
non-memory per-tenant ledger releases its kinds through the Verus-verified
destroy_plan (crates/kernel/src/destroy_plan.rs: plan() covers every kind
once, first_residue is None iff the row is clean).

This lint closes the source side, so a new resource cannot escape it:

1. KINDS: each named resource kind (tasks, fds, mounts, frames, sockets,
   timers, cgroup, kobjs, dma, unix names, record locks, shm frames) maps to
   its release mechanism and every anchor of that mechanism is present.
2. REGISTRIES: every non-atomic `static` in crates/kernel/src (outside test
   modules) is classified (audited / raii / reap / weak / swept / per-cpu or
   bounded scratch / shared cache / kernel-only) and the class is checked
   (an audited registry is asserted zero in the teardown audit, a raii one
   is pruned by a Drop body that names it, a weak one stores only Weak, a
   bounded one has no growable container). A new unclassified static fails.
3. FD OBJECTS: every `FdEntry` variant is classified; kernel-object variants
   (pipes, eventfds, sockets) carry a KObj charge field in their payload, and
   slot-only variants are charged through the fd table (FdTable Drop subs
   FDS). A new unclassified variant fails.
4. LEDGER: TenantLedger::destroy and ::residue iterate destroy_plan::plan()
   and use first_residue; MountCharge's Drop releases Kind::Mounts.

`--selftest` mutates the sources and requires every mutant to be caught.
"""
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

LIB = "crates/kernel/src/lib.rs"
ABI = "crates/kernel/src/linux_abi.rs"
TASKS = "crates/kernel/src/linux_abi/tasks.rs"
LEDGER = "crates/kernel/src/tenant_ledger.rs"

# kind -> list of (file, literal anchor, why)
KINDS = {
    "tasks": [
        (TASKS, "PIDS_AUDIT_MISMATCH", "pids charge per session audited at teardown"),
        (LIB, 'assert_eq!(pids_bad, 0', "teardown audit asserts no pids charge leaked"),
    ],
    "fds": [
        ("crates/kernel/src/ownership.rs", "self.ledger.sub(self.charged);", "FdTable Drop releases every slot charge"),
        (ABI, "FdTable::from_slots_forced(fds, &FDS)", "process fd tables charge FDS"),
        (LIB, 'assert_eq!(fds, 0', "teardown audit asserts FDS is zero"),
    ],
    "kobjs": [
        (LIB, 'assert_eq!(kobjs, 0', "teardown audit asserts KOBJS is zero"),
        ("crates/kernel/src/quota.rs", "self.l.used.sub(self.n);", "KObj Drop releases its charge"),
    ],
    "sockets": [
        ("crates/kernel/src/linux_abi/inet_sys.rs", "_kobj: crate::quota::KObj,", "InetFile carries its KObj"),
        (ABI, "kobj: Option<crate::quota::KObj>,", "AF_UNIX Link carries its KObj"),
        (ABI, "la.lock().kobj = Some(ka);", "socketpair charges both ends"),
    ],
    "mounts": [
        ("crates/kernel/src/mounts.rs", "charge: crate::tenant_ledger::MountCharge", "mount tables hold a MountCharge"),
        (LIB, "TENANTS_LEDGER.residue()", "teardown audit checks per-tenant ledger residue"),
    ],
    "dma": [
        (LIB, "TENANTS_LEDGER.residue()", "DmaGrants kind audited with the ledger"),
    ],
    "frames": [
        (LIB, "hal::mm::domain_stats(d)", "teardown audit checks every tenant domain holds no frame"),
        (LIB, "linux_abi::sweep_shared_ro();", "reclaimable shared cache dropped before the frame audit"),
    ],
    "timers": [
        (ABI, "real_timer: crate::timedwait::RealTimer,", "ITIMER_REAL/alarm state lives in the process (freed with it)"),
    ],
    "cgroup": [
        ("crates/kernel/src/cgroup_members.rs", "linux_abi::tasks::cgroup_members", "cgroup.procs/threads derived from live tasks, no registry"),
    ],
    "unix_names": [
        ("crates/kernel/src/linux_abi/unix_sys.rs", "names.remove(&k);", "UnixMeta Drop unbinds its name"),
    ],
    "record_locks": [
        (TASKS, "crate::reclock::release_pid(", "exit drops the process's record locks"),
    ],
    "shm_frames": [
        ("crates/kernel/src/linux_abi/shm_anon.rs", "drop_owner(owner);", "ShmObject Drop gives up its HELD counts"),
    ],
}

# static -> (class, arg). Classes:
#   audited <lib.rs token>   asserted zero / residue-checked in the teardown audit
#   raii <DropType>          `impl Drop for DropType` body (or a fn it calls in the same file) names the static
#   reap <fn>                fn <fn> in the static's file names the static and is called from tasks.rs
#   weak                     declaration stores only Weak<...> values
#   swept <lib.rs token>     reclaimable, swept before the audit
#   bounded                  fixed-size, no growable container (per-CPU / scratch)
#   drained <fn>             transient queue emptied by fn (mem::take)
#   shared                   cross-tenant content-addressed cache (no tenant state)
#   kernel                   boot / kernel-only state, never tenant-keyed
STATICS = {
    "SCHED": ("audited", "PIDS_AUDIT_MISMATCH"),
    "FDS": ("audited", "linux_abi::FDS.used()"),
    "KOBJS": ("audited", "linux_abi::KOBJS.used()"),
    "TENANTS_LEDGER": ("audited", "TENANTS_LEDGER.residue()"),
    "NAMES": ("raii", "UnixMeta"),
    "HELD": ("raii", "ShmObject"),
    "REG": ("weak", None),
    "LOCKS": ("reap", "release_pid"),
    "SHARED_RO_PAGES": ("swept", "sweep_shared_ro()"),
    "PENDING": ("drained", "take"),
    "REWOUND": ("bounded", None),
    "LEASE": ("bounded", None),
    "MERGING": ("bounded", None),
    "BILLING": ("bounded", None),
    "SLOT": ("bounded", None),
    "DOCKS": ("bounded", None),
    "CPU_STAT_LAST": ("bounded", None),
    "CPU_WEIGHTS": ("bounded", None),
    "STATE": ("shared", None),
    "SEAL": ("kernel", None),
    "STACK": ("kernel", None),
    "VDSO": ("kernel", None),
    "EXT_DNS": ("kernel", None),
    "MARKS": ("kernel", None),
    "IMDS_ID": ("kernel", None),
    "FORCE": ("kernel", None),
    "CONSOLE_CAPTURE": ("capture", None),
    "CENSUS": ("kernel", None),
    "STACK_GROWTH": ("kernel", None),
}

FD_KOBJ = {  # variant -> (file, struct, field)
    "PipeRead": (ABI, "PipeBuf", "_kobj: crate::quota::KObj"),
    "PipeWrite": (ABI, "PipeBuf", "_kobj: crate::quota::KObj"),
    "EventFd": (ABI, "EventCounter", "_kobj: crate::quota::KObj"),
    "Local": (ABI, "Link", "kobj: Option<crate::quota::KObj>"),
    "Socket": ("crates/kernel/src/linux_abi/inet_sys.rs", "InetFile", "_kobj: crate::quota::KObj"),
}
FD_SLOT_ONLY = {"Path", "ConsoleOut", "File", "Epoll", "SignalFd", "Reset"}

STATIC_RE = re.compile(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?static\s+([A-Z_0-9]+)\s*:\s*([^=]+)=", re.M)
ATOMIC_RE = re.compile(r"Atomic[A-Z][a-z0-9]*|^\s*(?:u64|usize|i64|u32)\s*$")


def strip_tests(t):
    # Drop `#[cfg(test)] mod ... { ... }` and `#[cfg(kani)] mod ... { ... }` blocks.
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\((?:test|kani)\)\]\s*(?:#\[[^\]]*\]\s*)*mod\s+\w+\s*\{", t):
        if m.start() < i:
            continue
        out.append(t[i:m.start()])
        j, d = m.end(), 1
        while d and j < len(t):
            d += {"{": 1, "}": -1}.get(t[j], 0)
            j += 1
        i = j
    out.append(t[i:])
    return "".join(out)


def block(src, head_re):
    m = re.search(head_re, src)
    if not m:
        return ""
    i = src.find("{", m.end() - 1)
    if i < 0:
        return ""
    j, d = i + 1, 1
    while d and j < len(src):
        d += {"{": 1, "}": -1}.get(src[j], 0)
        j += 1
    return src[m.start():j]


def check(root):
    errs = []
    rd = lambda f: (root / f).read_text()

    # 1. kinds
    for kind, anchors in KINDS.items():
        for f, tok, why in anchors:
            if tok not in rd(f):
                errs.append(f"kind {kind}: {f} lacks `{tok}` ({why})")

    # 2. registries
    seen = {}
    for p in sorted((root / "crates/kernel/src").rglob("*.rs")):
        t = strip_tests(p.read_text())
        rel = str(p.relative_to(root))
        for m in STATIC_RE.finditer(t):
            name, ty = m.group(1), m.group(2).strip()
            if ATOMIC_RE.search(ty) or ty.startswith("&") and "[u8]" in ty:
                continue
            # function-local statics inside test/kani helpers are already stripped
            seen.setdefault(name, []).append((rel, ty, t))
    for name, sites in seen.items():
        if name not in STATICS:
            errs.append(f"registry {name} ({sites[0][0]}) unclassified: say how tenant destroy releases it")
            continue
        cls, arg = STATICS[name]
        for rel, ty, t in sites:
            if cls == "audited":
                if arg not in rd(LIB):
                    errs.append(f"registry {name}: teardown audit lacks `{arg}`")
            elif cls == "raii":
                body = block(t, r"impl\s+Drop\s+for\s+" + re.escape(arg) + r"\b")
                calls = set(re.findall(r"\b([a-z_][a-z0-9_]*)\(", body))
                helpers = "".join(block(t, r"\bfn\s+" + c + r"\b") for c in calls)
                if name not in body and name not in helpers:
                    errs.append(f"registry {name}: Drop for {arg} does not prune it")
            elif cls == "reap":
                fb = block(t, r"(?m)^pub(?:\(crate\))? fn\s+" + re.escape(arg) + r"\b")
                if name not in fb:
                    errs.append(f"registry {name}: fn {arg} does not touch it")
                if f"{arg}(" not in strip_tests(rd(TASKS)):
                    errs.append(f"registry {name}: exit/reap path never calls {arg}")
            elif cls == "capture":
                compact = " ".join(t.split())
                for clause in (
                    "CONSOLE_CAPTURE.get(mm::current_domain() as usize)",
                    "let Some(slot) = capture_slot() else { return true }; let mut cap = slot.lock();",
                    "append_capture(buf, src);",
                    "if let Some(slot) = capture_slot() { *slot.lock() = Some(Vec::with_capacity(CONSOLE_CAPTURE_MAX));",
                    "capture_slot().and_then(|slot| slot.lock().take()).unwrap_or_default()",
                    "let (old, skip) = capture_plan::discard(buf.len(), src.len(), CONSOLE_CAPTURE_MAX); buf.drain(..old); if let Some(suffix) = src.get(skip..) { buf.extend_from_slice(suffix); }",
                ):
                    if compact.count(clause) != 1:
                        errs.append(f"registry {name}: review capture adapter {clause}")
            elif cls == "weak":
                if "Weak<" not in ty or re.search(r"\bArc<", ty):
                    errs.append(f"registry {name}: declared weak but holds strong refs ({ty})")
            elif cls == "swept":
                if arg not in rd(LIB):
                    errs.append(f"registry {name}: not swept before the audit")
            elif cls == "drained":
                if "core::mem::take" not in block(t, r"\bfn\s+" + re.escape(arg) + r"\b"):
                    errs.append(f"registry {name}: fn {arg} does not drain it")
            if cls in ("bounded", "drained") or cls == "kernel":
                if re.search(r"BTreeMap|HashMap|BTreeSet", ty):
                    errs.append(f"registry {name}: classified {cls} but is a growable keyed map ({ty})")
    for name in STATICS:
        if name not in seen:
            errs.append(f"registry {name}: classified but not found (stale table)")

    # 3. fd objects
    abi = rd(ABI)
    fd = block(abi, r"\benum\s+FdEntry\b")
    variants = re.findall(r"^\s{4}([A-Z][A-Za-z]*)\b", fd, re.M)
    for v in variants:
        if v in FD_KOBJ:
            f, st, field = FD_KOBJ[v]
            sb = block(rd(f), r"\bstruct\s+" + st + r"\b")
            if field not in sb:
                errs.append(f"fd object {v}: struct {st} lacks `{field}` (charge survives?)")
        elif v not in FD_SLOT_ONLY:
            errs.append(f"fd object {v}: unclassified FdEntry variant (charge it with a KObj or list as slot-only)")
    for v in list(FD_KOBJ) + sorted(FD_SLOT_ONLY):
        if v not in variants:
            errs.append(f"fd object {v}: classified but not an FdEntry variant (stale table)")

    # 4. ledger
    led = rd(LEDGER)
    d = block(led, r"pub fn destroy\(")
    if "destroy_plan::plan()" not in d or "CellOp::Destroy" not in d:
        errs.append("ledger: TenantLedger::destroy does not commit Destroy over destroy_plan::plan()")
    r = block(led, r"pub fn residue\(")
    if "destroy_plan::plan()" not in r or "first_residue" not in r:
        errs.append("ledger: TenantLedger::residue does not use plan()/first_residue")
    md = block(led, r"impl\s+Drop\s+for\s+MountCharge")
    if "release(self.tenant, Kind::Mounts" not in md:
        errs.append("ledger: MountCharge Drop does not release its mounts")
    return errs


MUTANTS = [
    (ABI, "CONSOLE_CAPTURE.get(mm::current_domain() as usize)", "CONSOLE_CAPTURE.get(0)", "console capture aliases domains"),
    (ABI, "capture_slot().and_then(|slot| slot.lock().take()).unwrap_or_default()", "capture_slot().and_then(|slot| slot.lock().clone()).unwrap_or_default()", "console capture survives collection"),
    (ABI, "buf.extend_from_slice(suffix);", "buf.extend_from_slice(src);", "oversized write bypasses capture bound"),
    (ABI, "    /// Its `fs.file-max` charge, released when the counter drops.\n    _kobj: crate::quota::KObj,\n", "", "eventfd counter carries no KObj"),
    (ABI, "    Reset,\n}", "    Reset,\n    TimerFd(u64),\n}", "new unclassified fd object"),
    ("crates/kernel/src/linux_abi/unix_sys.rs", "static AUTOBIND:", "static BOUND_BY_PID: SpinLock<BTreeMap<i64, u8>> = SpinLock::new(BTreeMap::new());\nstatic AUTOBIND:", "new unclassified tenant registry"),
    (LIB, 'assert_eq!(fds, 0', 'let _ = (fds, 0', "teardown audit stops checking FDS"),
    (TASKS, "crate::reclock::release_pid(", "crate::reclock::release_pid_noop(", "exit no longer drops record locks"),
    ("crates/kernel/src/linux_abi/unix_sys.rs", "                names.remove(&k);", "                let _ = &k;", "UnixMeta Drop keeps its bound name"),
    (LEDGER, "TENANTS_LEDGER.release(self.tenant, Kind::Mounts, self.n);", "let _ = self.n;", "MountCharge Drop keeps the charge"),
    ("crates/kernel/src/linux_abi/shm_file.rs", "Weak<ShmObject>>>", "Arc<ShmObject>>>", "shm name registry pins objects"),
    ("crates/kernel/src/ownership.rs", "self.ledger.sub(self.charged);", "let _ = self.charged;", "FdTable Drop keeps the fd charge"),
    (LEDGER, "for k in destroy_plan::plan() {\n            if let Some(c)", "for k in [Kind::Mounts] {\n            if let Some(c)", "destroy bypasses the verified plan"),
]


def selftest():
    ok = True
    if check(ROOT):
        print("selftest: tree not clean", file=sys.stderr)
        return False
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)
        shutil.copytree(ROOT / "crates/kernel/src", base / "crates/kernel/src")
        for f, old, new, what in MUTANTS:
            p = base / f
            src = p.read_text()
            if src.count(old) != 1:
                print(f"MUTANT {what}: pattern not unique in {f} ({src.count(old)})")
                ok = False
                continue
            p.write_text(src.replace(old, new))
            caught = check(base)
            p.write_text(src)
            print(f"{'caught' if caught else 'MISSED'}: {what}" + (f" -> {caught[0]}" if caught else ""))
            ok &= bool(caught)
    return ok


def main():
    errs = check(ROOT)
    for e in errs:
        print("FAIL", e)
    if not errs:
        print(f"verify-destroy-complete: {len(KINDS)} kinds, {len(STATICS)} registries, "
              f"{len(FD_KOBJ) + len(FD_SLOT_ONLY)} fd objects classified: OK")
    rc = 1 if errs else 0
    if "--selftest" in sys.argv:
        if not selftest():
            rc = 1
        else:
            print(f"selftest: {len(MUTANTS)}/{len(MUTANTS)} mutants caught")
    sys.exit(rc)


if __name__ == "__main__":
    main()
