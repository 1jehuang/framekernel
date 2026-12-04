#!/usr/bin/env python3
"""Rank kernel ops by excess HAL work over their Linux-ABI minimum.

Input: serial logs with `[cost] <tag> op=<op> n=<calls> ticks=<t> k=v ...`
lines (kernel feature `cost`, scripts/cost-run.sh). Output: a Markdown
report (docs/EFFICIENCY.md) with, per op summed over every workload:
observed HAL work, the ABI-minimum HAL work for the same calls, the ratio
observed/minimum, and the excess, all in estimated cycles (WEIGHTS), ranked
by total excess.

usage: waste-report.py [--title T] LABEL=LOG [LABEL=LOG ...] > docs/EFFICIENCY.md
       waste-report.py --json LABEL=LOG ...   (machine-readable rows)
"""
import json
import re
import sys
from collections import defaultdict

KINDS = ["cr3", "ipi", "tlb_lpg", "tlb_lfull", "tlb_rpg", "tlb_rfull", "zero_pg",
         "cin_b", "cout_b", "copies", "pf", "pt_pg", "frames", "locks", "spins", "allocs"]

# Estimated cycles per unit on a current x86 server core (KVM guest, KPTI on).
# Only used to put different kinds on one axis for ranking; the per-kind
# counts are reported raw next to them.
WEIGHTS = {
    "cr3": 250,        # mov cr3 (PCID, no flush) + KPTI partner
    "ipi": 2500,       # ICR write + remote interrupt entry/exit (KVM exit)
    "tlb_lpg": 150,    # invlpg/invpcid one address
    "tlb_lfull": 600,  # full local flush + refill cost
    "tlb_rpg": 4000,   # remote round: IPI + ack spin (initiator side)
    "tlb_rfull": 5000,
    "zero_pg": 350,    # 4 KiB rep stosb
    "cin_b": 0.08,     # ~12 B/cycle usercopy
    "cout_b": 0.08,
    "copies": 60,      # STAC/CLAC + range check + fixup setup per call
    "pf": 1200,        # #PF entry/exit + walk (excl. the work it triggers)
    "pt_pg": 100,      # allocation bookkeeping (zeroing counted in zero_pg)
    "frames": 80,      # frame allocator pop + charge
    "locks": 25,       # uncontended lock/unlock pair
    "spins": 10,
    "allocs": 70,      # kernel heap alloc+free (free-list, global lock)
}
BASE = 150  # syscall entry/exit floor (SYSCALL/SYSRET + KPTI CR3 pair) per call

SYSNAMES = {
    0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat", 6: "lstat",
    7: "poll", 8: "lseek", 9: "mmap", 10: "mprotect", 11: "munmap", 12: "brk",
    13: "rt_sigaction", 14: "rt_sigprocmask", 15: "rt_sigreturn", 16: "ioctl",
    17: "pread64", 18: "pwrite64", 19: "readv", 20: "writev", 21: "access", 22: "pipe",
    23: "select", 24: "sched_yield", 25: "mremap", 28: "madvise", 32: "dup", 33: "dup2",
    35: "nanosleep", 39: "getpid", 41: "socket", 42: "connect", 44: "sendto",
    45: "recvfrom", 56: "clone", 57: "fork", 58: "vfork", 59: "execve", 60: "exit",
    61: "wait4", 62: "kill", 63: "uname", 72: "fcntl", 74: "fsync", 76: "truncate",
    77: "ftruncate", 78: "getdents", 79: "getcwd", 80: "chdir", 82: "rename", 83: "mkdir",
    84: "rmdir", 86: "link", 87: "unlink", 89: "readlink", 90: "chmod", 95: "umask",
    96: "gettimeofday", 97: "getrlimit", 99: "sysinfo", 102: "getuid", 104: "getgid",
    107: "geteuid", 108: "getegid", 110: "getppid", 158: "arch_prctl", 186: "gettid",
    202: "futex", 204: "sched_getaffinity", 217: "getdents64", 218: "set_tid_address",
    228: "clock_gettime", 230: "clock_nanosleep", 231: "exit_group", 232: "epoll_wait",
    233: "epoll_ctl", 257: "openat", 262: "newfstatat", 263: "unlinkat", 267: "readlinkat",
    269: "faccessat", 270: "pselect6", 271: "ppoll", 273: "set_robust_list",
    281: "epoll_pwait", 290: "eventfd2", 291: "epoll_create1", 292: "dup3", 293: "pipe2",
    302: "prlimit64", 318: "getrandom", 319: "memfd_create", 332: "statx",
    334: "rseq", 435: "clone3", 436: "close_range", 439: "faccessat2",
}

# Calls that may legitimately block and switch to another task (one CR3
# switch away and one back) and wake a peer on another CPU (one IPI).
BLOCKING = {"read", "write", "poll", "select", "sched_yield", "nanosleep", "wait4",
            "futex", "clock_nanosleep", "epoll_wait", "epoll_pwait", "ppoll",
            "pselect6", "pause", "readv", "writev", "recvfrom", "sendto", "connect",
            "exit", "exit_group", "execve", "vfork", "clone", "clone3", "fork", "kill"}
PATH_CALLS = {"open", "openat", "stat", "lstat", "newfstatat", "statx", "access",
              "faccessat", "faccessat2", "readlink", "readlinkat", "unlink", "unlinkat",
              "mkdir", "rmdir", "rename", "chdir", "chmod", "link", "truncate", "execve"}
# Calls whose ABI result is data the kernel must copy (bytes observed are
# taken as the minimum; the excess shows up in copy *calls*, not bytes).
VEC = {"readv", "writev"}


def minimum(op, n, o):
    """ABI-minimum HAL work for `n` calls of `op`, given observed totals `o`.

    The minimum is what a Linux-ABI-exact kernel with CoW fork, lazy mmap,
    page-cache reads, path-lookup caching and a vDSO cannot avoid:
    bytes the ABI defines as copied, one usercopy per user buffer, no heap
    allocation on read-side calls, no zeroing except for fresh anonymous
    pages, no TLB invalidation for mappings that only gain permissions.
    """
    m = {k: 0 for k in KINDS}
    m["cin_b"] = o["cin_b"]
    m["cout_b"] = o["cout_b"]
    m["locks"] = 2 * n           # task/fd-table lookup + object
    m["copies"] = min(o["copies"], 2 * n)
    m["allocs"] = 0
    if op in VEC:
        m["copies"] = o["copies"]  # one per iovec + the iovec array
    if op in PATH_CALLS:
        # One bulk strncpy of the path + one result struct, a dentry-cache
        # hit allocates nothing (open allocates the file object).
        m["copies"] = min(o["copies"], 2 * n)
        m["allocs"] = n if op in ("open", "openat") else 0
    if op in BLOCKING:
        m["cr3"] = min(o["cr3"], 2 * n)
        m["ipi"] = min(o["ipi"], n)
        m["tlb_lfull"] = 0
    if op == "fault":
        # One fresh frame (zeroed for anon, copied for CoW / private file),
        # and the page-table pages the mapping truly needs (taken as observed).
        m["pf"] = n
        m["frames"] = min(o["frames"], n + o["pt_pg"])
        m["zero_pg"] = min(o["zero_pg"], n)
        m["pt_pg"] = o["pt_pg"]
        m["tlb_lpg"] = min(o["tlb_lpg"], n)  # CoW break invalidates the old RO entry
        m["locks"] = 3 * n
        m["copies"] = 0
        m["cin_b"] = m["cout_b"] = 0
    elif op == "fork":
        # CoW fork: copy the page tables (Linux: O(PT pages), no data pages),
        # write-protect the parent once (one local full flush, one remote
        # round if the parent is live on another CPU), O(1) task structures.
        m["pt_pg"] = o["pt_pg"]
        m["frames"] = o["pt_pg"] + 4   # PT pages + kernel stack
        m["zero_pg"] = 4               # kernel stack; copied PT pages need no zeroing
        m["tlb_lfull"] = min(o["tlb_lfull"], n)
        m["tlb_rfull"] = min(o["tlb_rfull"], n)
        m["ipi"] = min(o["ipi"], n)
        m["allocs"] = 16 * n
        m["locks"] = 8 * n
    elif op == "exec":
        # Lazy ELF mapping: PT pages for text/data/stack + 1 stack page;
        # argv/env strings copied once.
        m["pt_pg"] = min(o["pt_pg"], 8 * n)
        m["frames"] = min(o["frames"], 10 * n)
        m["zero_pg"] = min(o["zero_pg"], 10 * n)
        m["cr3"] = min(o["cr3"], n)
        m["allocs"] = 32 * n
        m["locks"] = 8 * n
        m["copies"] = o["copies"]
    elif op in ("freeze", "thaw", "rollback", "export"):
        # O(1) snapshot ops: a fixed number of allocations, no data copies.
        m["allocs"] = 4 * n
        m["locks"] = 4 * n
        m["frames"] = 0
        m["cin_b"] = m["cout_b"] = 0
    elif op in ("mmap", "brk", "mremap"):
        pass  # lazy: no frames, no zeroing, no PT pages, no flush
    elif op in ("munmap", "mprotect", "madvise"):
        # One ranged invalidation: local per-page up to 32 pages else one full
        # flush, and at most one remote round per call.
        m["tlb_lpg"] = o["tlb_lpg"]
        m["tlb_lfull"] = min(o["tlb_lfull"], n)
        m["tlb_rpg"] = min(o["tlb_rpg"], n)
        m["tlb_rfull"] = min(o["tlb_rfull"], n)
        m["ipi"] = min(o["ipi"], n)
        m["locks"] = 3 * n
    elif op in ("write", "pwrite64", "writev"):
        # Page-cache growth: one frame per new 4 KiB of file data.
        m["frames"] = min(o["frames"], -(-o["cin_b"] // 4096) + n)
    elif op == "other":
        m = dict(o)  # interrupts/scheduler outside any op: not judged
    return m


def cost(d):
    return sum(WEIGHTS[k] * d.get(k, 0) for k in KINDS)


LINE = re.compile(r"\[cost\] (\S+) op=(\S+) n=(\d+) ticks=(\d+)(.*)")


def parse(paths):
    rows = defaultdict(lambda: {"n": 0, "ticks": 0, "o": {k: 0 for k in KINDS},
                                "workloads": defaultdict(float)})
    for label, path in paths:
        with open(path, "rb") as f:
            for raw in f:
                line = raw.decode("utf-8", "replace").strip().replace("\r", "")
                mm = LINE.search(line)
                if not mm:
                    continue
                tag, op, n, ticks, rest = mm.groups()
                if op.startswith("sys"):
                    nr = int(op[3:])
                    op = SYSNAMES.get(nr, f"sys{nr}")
                kv = dict(x.split("=", 1) for x in rest.split())
                r = rows[op]
                r["n"] += int(n)
                r["ticks"] += int(ticks)
                obs = {k: int(kv.get(k, 0)) for k in KINDS}
                for k in KINDS:
                    r["o"][k] += obs[k]
                mn = minimum(op, int(n), obs)
                r["workloads"][f"{label}:{tag}"] += cost(obs) - cost(mn)
    out = []
    for op, r in rows.items():
        n = r["n"]
        mn = minimum(op, n, r["o"])
        obs_c = BASE * n + cost(r["o"])
        min_c = BASE * n + cost(mn)
        excess = {k: r["o"][k] - mn[k] for k in KINDS if r["o"][k] > mn[k]}
        top_wl = sorted(r["workloads"].items(), key=lambda x: -x[1])[:2]
        out.append({
            "op": op, "n": n, "ticks": r["ticks"], "observed": r["o"], "minimum": mn,
            "obs_cyc": obs_c, "min_cyc": min_c, "ratio": obs_c / max(min_c, 1),
            "excess_cyc": max(obs_c - min_c, 0), "excess": excess,
            "top_workloads": [w for w, c in top_wl if c > 0],
        })
    out.sort(key=lambda x: -x["excess_cyc"])
    return out


def fmt_n(v):
    v = float(v)
    for unit, s in ((1e9, "G"), (1e6, "M"), (1e3, "k")):
        if abs(v) >= unit:
            return f"{v / unit:.1f}{s}"
    return f"{v:.0f}"


def markdown(rows, title, labels):
    total_excess = sum(r["excess_cyc"] for r in rows) or 1
    print(f"# {title}\n")
    print("Generated by `scripts/waste-report.sh` from `[cost]` lines (kernel feature")
    print("`cost`, `hal::cost`). Workloads: " + ", ".join(f"`{l}`" for l in labels) + ".\n")
    print("Each op is charged the HAL work done while it was the innermost open op")
    print("(`hal::cost::scope`): faults inside a syscall count as `fault`, fork inside")
    print("clone counts as `fork`. **observed** and **minimum** are estimated cycles")
    print("(per-kind counts x `WEIGHTS` in `scripts/waste-report.py`, plus a")
    print(f"{BASE}-cycle syscall floor per call); **minimum** is the HAL work the Linux")
    print("ABI requires for the same calls and bytes (rules below). **excess** lists the")
    print("per-kind counts above the minimum. `ticks/call` is measured exclusive TSC per")
    print("call (instructions under `-icount`).\n")
    print("| # | op | calls | ticks/call | observed/min | excess (est. cyc) | share | excess by kind (count over min) |")
    print("|---|---|---:|---:|---:|---:|---:|---|")
    for i, r in enumerate([r for r in rows if r["op"] != "other"][:40], 1):
        ex = sorted(r["excess"].items(), key=lambda kv: -WEIGHTS[kv[0]] * kv[1])[:4]
        exs = ", ".join(f"{k} +{fmt_n(v)}" for k, v in ex) or "-"
        print(f"| {i} | `{r['op']}` | {fmt_n(r['n'])} | {fmt_n(r['ticks'] / max(r['n'], 1))} | "
              f"{r['ratio']:.2f}x | {fmt_n(r['excess_cyc'])} | "
              f"{100 * r['excess_cyc'] / total_excess:.1f}% | {exs} |")
    print("\n## Per-call HAL work of the top ops\n")
    print("| op | " + " | ".join(KINDS) + " |")
    print("|---|" + "---:|" * len(KINDS))
    for r in [r for r in rows if r["op"] != "other"][:20]:
        n = max(r["n"], 1)
        print(f"| `{r['op']}` | " + " | ".join(
            (f"{r['observed'][k] / n:.2f}" if r['observed'][k] else "") for k in KINDS) + " |")
    print("\n## ABI minimum rules (`minimum()` in scripts/waste-report.py)\n")
    print(MIN_RULES)


MIN_RULES = """\
| op | ABI minimum HAL work |
|---|---|
| every syscall | entry/exit floor; bytes the ABI defines as copied (`read(n)` = bytes returned, `write(n)` = n); at most 2 usercopy calls (args in, result out); 2 lock acquisitions; **0 heap allocations**; no zeroing, frames, PT pages, TLB flushes or IPIs |
| `readv`/`writev` | one usercopy per iovec plus the iovec array |
| path calls (`open*`, `stat*`, `access`, `readlink*`, `unlink*`, ...) | one bulk path copy + one result copy (a per-byte or per-chunk path copy is excess); a dentry-cache hit allocates nothing; `open*` allocates one file object |
| blocking calls (`read`, `poll`, `futex`, `wait4`, `nanosleep`, ...) | may switch address space (2 CR3 loads) and wake one peer (1 IPI) per call |
| `mmap`, `brk`, `mremap` | O(1) VMA update: no frames, zeroing, PT pages or TLB flushes (lazy) |
| `munmap`, `mprotect`, `madvise` | one ranged invalidation: per-page local invalidations, at most one local full flush and one remote round per call |
| `write`, `pwrite64`, `writev` | one page-cache frame per new 4 KiB of file data |
| page fault | 1 frame (+ needed PT pages), 1 zeroed page for anonymous, 1 local invalidation for a CoW break; no heap allocation, no remote shootdown |
| fork | CoW: copy page-table pages only (no data pages), 4 frames for the kernel stack, one local + one remote full flush to write-protect the parent, O(1) (16) heap allocations |
| exec | lazy ELF mapping: <= 8 PT pages and <= 10 zeroed frames (stack, bss tail), 1 CR3 switch, argv/env copied once, O(1) (32) allocations |
| freeze / thaw / rollback / export | O(1): <= 4 allocations, no frames, no data copies (export: O(changed) is required and judged by bytes elsewhere) |
"""


def main(argv):
    title = "Kernel efficiency: HAL work over the Linux-ABI minimum"
    as_json = False
    pairs = []
    it = iter(argv)
    for a in it:
        if a == "--title":
            title = next(it)
        elif a == "--json":
            as_json = True
        else:
            label, _, path = a.partition("=")
            pairs.append((label if path else a, path or a))
    rows = parse(pairs)
    if as_json:
        json.dump(rows, sys.stdout, indent=1, default=dict)
        return
    markdown(rows, title, [p[0] for p in pairs])


if __name__ == "__main__":
    main(sys.argv[1:])
