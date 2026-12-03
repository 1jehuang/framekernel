#!/usr/bin/env python3
"""Four-system comparison table (markdown) for README/report.

usage: bench-table.py GUEST_CONSOLE_LOG BASELINE_LOG...

GUEST_CONSOLE_LOG: rust-kernel console with `[bench] tsc_hz=` and the
  end-of-run `[bench-summary] LABEL n= first= med= ... cyc` lines.
BASELINE_LOG: any of aws-linux-baseline ([linux-bench]), aws-gvisor-baseline
  ([gvisor-systrap-bench], [gvisor-kvm-bench]), aws-firecracker-baseline
  ([fc-bench]) outputs; per-sample `NAME sample=I rc=0 ns=` lines.

Cells are median ms (n). A second table gives every (workload, system) row
n, p10/p50/p90, a distribution-free 95% CI of the median and an n<SAMPLES flag
(scripts/benchstats.py); SAMPLES defaults to 30. rk rows need the streamed
[bench-sample] lines for percentiles/CI; summary-only rk rows show p50 only. Ratio columns are baseline_median / rust-kernel_median
(>1.00 means rust-kernel is faster). Missing data prints '-'; nothing is
extrapolated.
"""
import re
import statistics as st
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import benchstats  # noqa: E402

# baseline workload name -> guest [bench-summary] label
GUEST_LABEL = {
    "std_link": "/workspace/std_app.rs",
    "cargo_build": "build",
}
SYSTEMS = [
    ("linux-bench", "AL2023"),
    ("gvisor-systrap-bench", "gVisor systrap"),
    ("gvisor-kvm-bench", "gVisor KVM"),
    ("fc-bench", "Firecracker"),
]


def guest(path):
    hz, out, runs, last = None, {}, {}, None
    for line in open(path, errors="replace"):
        # Streamed per-sample lines; the first of each consecutive run is the
        # acceptance sample (excluded, as in [bench-summary]).
        m = re.search(r"\[bench-sample\] (\S+) i=(\d+) cyc=(\d+)", line)
        if m and (m.group(1), m.group(2)) not in runs.get("_seen", set()):
            runs.setdefault("_seen", set()).add((m.group(1), m.group(2)))
            if last != m.group(1):
                runs[m.group(1)] = []  # first sample of a run: acceptance
            else:
                runs[m.group(1)].append(int(m.group(3)))
            last = m.group(1)
        m = re.search(r"\[bench\] tsc_hz=(\d+)", line)
        if m:
            hz = int(m.group(1))
        m = re.search(r"\[bench-summary\] (\S+) n=(\d+) first=\d+ med=(\d+) ", line)
        if m:
            out[m.group(1)] = (int(m.group(3)), int(m.group(2)))  # last wins
    if hz is None:
        sys.exit("guest log has no [bench] tsc_hz= line")
    # Truncated run (TTL kill): no summary, use the streamed samples.
    for k, v in runs.items():
        if k != "_seen" and k not in out and v:
            out[k] = (st.median(v), len(v))
    ms = 1e3 / hz
    samples = {k: [c * ms for c in v] for k, v in runs.items() if k != "_seen" and v}
    return {k: (c * ms, n, samples.get(k) if samples.get(k) and len(samples[k]) == n else None)
            for k, (c, n) in out.items()}


def baselines(paths):
    data, seen = {}, set()
    for p in paths:
        for line in open(p, errors="replace"):
            m = re.search(r"\[([a-z0-9-]+-bench)\] (\S+) sample=(\d+) rc=0 ns=(\d+)", line)
            if not m or m.group(1, 2, 3) in seen:
                continue
            seen.add(m.group(1, 2, 3))
            data.setdefault(m.group(1), {}).setdefault(m.group(2), []).append(int(m.group(4)) / 1e6)
    return data


def failures(paths):
    """(system, workload) -> (failed samples, rc, first stderr line) for
    samples with rc != 0; the launchers print up to 400 B of stderr after a
    failed sample, as the next line(s) with the same tag."""
    out, seen = {}, set()
    for p in paths:
        pend = None
        for line in open(p, errors="replace"):
            m = re.search(r"\[([a-z0-9-]+-bench)\] (.*)$", line.rstrip())
            if not m:
                continue
            t, rest = m.groups()
            s = re.match(r"(\S+) sample=(\d+) rc=(\d+) ns=", rest)
            if s:
                pend = None
                if s.group(3) != "0" and (t, s.group(1), s.group(2)) not in seen:
                    seen.add((t, s.group(1), s.group(2)))
                    n, rc, err = out.get((t, s.group(1)), (0, s.group(3), ""))
                    out[(t, s.group(1))] = (n + 1, rc, err)
                    pend = (t, s.group(1))
            elif pend and pend[0] == t:
                # Only the line right after the failed sample is its stderr.
                n, rc, err = out[pend]
                if not err and rest.strip() and not re.match(
                        r"\S+ (warmup|verify)|\[bench-summary\]|FORKRSS|raw_", rest):
                    out[pend] = (n, rc, rest.strip()[:160])
                pend = None
    return out


# How each system runs the workloads (privilege, root, sysctls). Printed above
# the table so namespace rows (46-mount-ns, 47-bwrap) are read correctly.
PRIVILEGE = (
    "Privilege: rust-kernel: workloads run as uid 0 in the guest, user/mount namespaces native. "
    "AL2023: uid 0 via EC2 user-data, chroot /rk0, no sysctl changes; NAME.userns rows "
    "(46-mount-ns, 47-bwrap) instead nsenter a pivot_root'ed mount namespace rooted at /rk0, "
    "because Linux denies CLONE_NEWUSER to chrooted processes. gVisor: runsc as root, "
    "stock flags except --network=none, workloads uid 0 in the sandbox. Firecracker: "
    "rk-bench-runner as uid 0 guest init on the firecracker-ci vmlinux-6.1 kernel, default sysctls."
)


# Retired workloads: historical rows stay readable but are labeled, never compared.
RETIRED = {
    "scripted_43-timed-waits": "RETIRED: rk-only, invalid on Linux (non-Linux errno asserts); see 44-timed-waits-linux",
    "scripted_46-orphan-teardown": "rk-only acceptance (session-root teardown of blocked survivors); baselines skip it (NAME.rkonly)",
}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    g, b = guest(sys.argv[1]), baselines(sys.argv[2:])
    fails, notes = failures(sys.argv[2:]), []
    want = int(os.environ.get("SAMPLES", "30"))
    short = []

    def cell(ms, n, who):
        if want and n < want:
            short.append(who)
            return f"{ms:.1f} (n={n}<{want})"
        return f"{ms:.1f} ({n})"
    systems = [(t, n) for t, n in SYSTEMS if t in b]
    names = []
    for t, _ in systems:
        names += [w for w in b[t] if w not in names]
    for t, w in fails:  # workloads that failed on every sample of a system
        if t in b and w not in names:
            names.append(w)
    print(PRIVILEGE + "\n")
    hdr = ["workload", "rust-kernel"] + [n for _, n in systems] + [f"{n}/rk" for _, n in systems]
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    dist = []
    for w in [n for n in names if n not in RETIRED]:
        label = GUEST_LABEL.get(w, w.removeprefix("scripted_"))
        rk = g.get(label)
        row = [w, cell(rk[0], rk[1], f"rust-kernel/{w}") if rk else "-"]
        if rk and rk[2]:
            dist.append([w, "rust-kernel"] + benchstats.row(rk[2], want))
        elif rk:
            d = benchstats.row([], want)
            d[0], d[2] = str(rk[1]), f"{rk[0]:.1f}"
            d[4] = "- (summary only)"
            d[5] = f"n<{want}" if want and rk[1] < want else ""
            dist.append([w, "rust-kernel"] + d)
        ratios = []
        for t, _ in systems:
            xs = b[t].get(w)
            med = st.median(xs) if xs else None
            if not xs and (t, w) in fails:
                # Every sample failed: say so (with the error) instead of a blank.
                n, rc, err = fails[(t, w)]
                notes.append(f"{dict(SYSTEMS)[t]} {w}: {n} samples rc={rc}" + (f": `{err}`" if err else ""))
                what = "unsupported in runsc" if t.startswith("gvisor") else "failed"
                if t.startswith("gvisor") and "mount_setattr" in err:
                    what = "unsupported (gVisor: mount_setattr ENOSYS)"
                row.append(f"{what} [{len(notes)}]")
            else:
                row.append(cell(med, len(xs), f"{t}/{w}") if xs else "-")
            if xs:
                dist.append([w, dict(SYSTEMS)[t]] + benchstats.row(xs, want))
            ratios.append(f"{med / rk[0]:.2f}" if xs and rk else "-")
        print("| " + " | ".join(row + ratios) + " |")
    for i, n in enumerate(notes, 1):
        print(f"\n[{i}] {n}" if i == 1 else f"[{i}] {n}")
    if dist:
        print("\n### Per-row distribution (ms)\n")
        hdr = ["workload", "system"] + benchstats.HEADER
        print("| " + " | ".join(hdr) + " |")
        print("|" + "---|" * len(hdr))
        for d in dist:
            print("| " + " | ".join(d) + " |")
        print("\n" + benchstats.NOTE)
    if short:
        total = sum(1 for d in dist)
        who = f"ALL {total} rows" if len(short) >= total else ", ".join(short)
        print(f"\nSHORT RUN (n<{want}, e.g. TTL kill or a short SAMPLES run; medians cover completed samples only): {who}")
    for w, note in RETIRED.items():
        rk = g.get(w.removeprefix("scripted_"))
        if rk or any(w in b[t] for t, _ in systems):
            print(f"\n{w}: {note}" + (f" (rk median {rk[0]:.1f} ms, n={rk[1]})" if rk else ""))


if __name__ == "__main__":
    main()
