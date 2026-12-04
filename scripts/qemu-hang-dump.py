#!/usr/bin/env python3
"""qemu-hang-dump.py QMP_SOCK SERIAL_LOG OUT [QUIET_SECS] [EFI]

Watches SERIAL_LOG. Once it has been quiet for QUIET_SECS (default 45) while
QEMU is still up, captures a post-mortem of the hung guest over QMP into OUT:
every vCPU's registers (`info registers -a`), 32 KiB of each vCPU's stack
from RSP (`memsave`, virtual, per CPU), and a heuristic backtrace (stack words
inside the kernel image) symbolized with llvm-symbolizer against EFI (the PE
plus its .pdb). Exits after one dump, or when QEMU goes away.
"""
import json, os, re, socket, struct, subprocess, sys, time

sock, serial, out = sys.argv[1], sys.argv[2], sys.argv[3]
quiet = int(sys.argv[4]) if len(sys.argv) > 4 else 45
efi = sys.argv[5] if len(sys.argv) > 5 else ""
STACK = 32768


def qmp():
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock)
    f = s.makefile("rw")
    json.loads(f.readline())
    def cmd(name, **args):
        f.write(json.dumps({"execute": name, "arguments": args}) + "\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "return" in r or "error" in r:
                return r
    cmd("qmp_capabilities")
    return cmd


def image_base():
    try:
        m = re.search(rb"high half: image at (0x[0-9a-f]+) \((0x[0-9a-f]+) bytes\)", open(serial, "rb").read())
        return (int(m.group(1), 16), int(m.group(2), 16)) if m else (None, None)
    except OSError:
        return (None, None)


def pe_image_base(path):
    d = open(path, "rb").read(4096)
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    return struct.unpack_from("<Q", d, pe + 24 + 24)[0]  # PE32+ ImageBase


def symbolize(addrs, base):
    if not efi or not os.path.exists(efi) or base is None:
        return {}
    pb = pe_image_base(efi)
    q = "\n".join(hex(a - base + pb) for a in addrs)
    try:
        r = subprocess.run(["llvm-symbolizer", "--obj=" + efi, "--functions=short", "--demangle"],
                           input=q, capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {a: f"<symbolizer: {e}>" for a in addrs}
    blocks = [b.strip().replace("\n", " @ ") for b in r.stdout.strip().split("\n\n")]
    return dict(zip(addrs, blocks))


def dump(cmd):
    os.makedirs(out, exist_ok=True)
    regs = cmd("human-monitor-command", **{"command-line": "info registers -a"})["return"]
    open(os.path.join(out, "registers.txt"), "w").write(regs)
    base, size = image_base()
    report = [f"image base={hex(base) if base else '?'} size={hex(size) if size else '?'}"]
    cpus = re.split(r"\nCPU#(\d+)\n", "\n" + regs)
    for i in range(1, len(cpus), 2):
        cpu, body = int(cpus[i]), cpus[i + 1]
        g = lambda r: int(re.search(rf"\b{r}=([0-9a-f]+)", body).group(1), 16)
        rip, rsp, rbp = g("RIP"), g("RSP"), g("RBP")
        cpl = int(re.search(r"CPL=(\d)", body).group(1)) if "CPL=" in body else -1
        hlt = " HLT" if " HLT=1" in body else ""
        report.append(f"\n== CPU {cpu} CPL={cpl}{hlt} rip={rip:#x} rsp={rsp:#x} rbp={rbp:#x}")
        path = os.path.join(out, f"stack-cpu{cpu}.bin")
        for n in (STACK, 8192, 4096 - (rsp & 4095)):  # stop short of an unmapped guard
            r = cmd("memsave", val=rsp, size=n, filename=os.path.abspath(path), **{"cpu-index": cpu})
            if "error" not in r:
                break
        words = []
        if "error" in r:
            report.append(f"   stack memsave failed: {r['error'].get('desc')}")
        else:
            data = open(path, "rb").read()
            words = [struct.unpack_from("<Q", data, o)[0] for o in range(0, len(data) - 7, 8)]
        frames = [rip] + [w for w in words if base and base <= w < base + size]
        syms = symbolize(sorted(set(frames)), base)
        for n, a in enumerate(frames[:64]):
            report.append(f"   #{n:<2} {a:#x} {syms.get(a, '')}")
    text = "\n".join(report) + "\n"
    open(os.path.join(out, "backtrace.txt"), "w").write(text)
    sys.stderr.write("[hang-dump] " + text.replace("\n", "\n[hang-dump] "))


last, idle, seen = -1, 0, False
while True:
    time.sleep(1)
    try:
        now = os.path.getsize(serial)
    except OSError:
        now = -1
    idle = idle + 1 if now == last else 0
    last = now
    up = os.path.exists(sock)
    seen |= up
    if seen and not up:  # QEMU exited (the loop removes the socket)
        sys.exit(0)
    if up and now >= 0 and idle >= quiet:
        try:
            dump(qmp())
        except Exception as e:  # QEMU exited mid-dump
            sys.stderr.write(f"[hang-dump] failed: {e}\n")
        sys.exit(0)
