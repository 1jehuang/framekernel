#!/usr/bin/env python3
"""Live-snapshot workspace bench, host side (matched to rk's snap_bench rk).

usage: snap-bench-host.py {fc|gvisor|criu} ROOTFS_DIR SNAP_BENCH SIZE_MB RSS_MB SAMPLES
         [--fc FIRECRACKER --vmlinux VMLINUX] [--runsc RUNSC [--platform systrap|kvm]]

The guest/container/process runs `snap_bench hold` (crates/usertest/snap_bench.c):
it builds the same workspace (git repo + warm target dir of SIZE_MB, a
3-process tree with RSS_MB touched) and waits for a trigger before running
the same first command. Per sample (after 1 warm-up), on a running instance V:

  freeze     checkpoint V          FC: PATCH /vm Paused + PUT /snapshot/create (Full)
                                   runsc: checkpoint; CRIU: criu dump
  thaw       restore A from it     FC: spawn VMM + PUT /snapshot/load resume
                                   runsc: restore; CRIU: criu restore -d
  fork       restore B from the same image while A lives (CRIU: n/a, pid clash)
  first_cmd  thaw start -> A printed its first-command result
  cmd        that first command alone, timed inside A

B (never triggered) is the next sample's V, so every freeze is of a
restored instance, like rk. Images live on tmpfs (SNAP_DIR, /dev/shm) to
measure the checkpointer, not the disk. Output: "[TAG] snap_<S>m_<metric>
sample=I rc=0 ns=N" with TAG fc-snap, gvisor-<platform>-snap, linux-snap.
"""
import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

ns = time.perf_counter_ns


def log(tag, s):
    print(f"[{tag}] {s}", flush=True)


class Lines:
    """Collect a child's stdout lines; wait for a substring."""

    def __init__(self, stream):
        self.buf, self.cv = [], threading.Condition()
        threading.Thread(target=self._pump, args=(stream,), daemon=True).start()

    def _pump(self, s):
        for raw in iter(s.readline, b""):
            with self.cv:
                self.buf.append(raw.decode(errors="replace").rstrip("\r\n"))
                self.cv.notify_all()
        with self.cv:
            self.buf.append(None)
            self.cv.notify_all()

    def wait(self, needle, timeout, start=0):
        end = time.monotonic() + timeout
        with self.cv:
            i = start
            while True:
                while i < len(self.buf):
                    if self.buf[i] is None:
                        raise RuntimeError(f"exited before {needle!r}: {self.buf[-20:]}")
                    if needle in self.buf[i]:
                        return self.buf[i], i + 1
                    i += 1
                left = end - time.monotonic()
                if left <= 0:
                    raise RuntimeError(f"timeout waiting for {needle!r}: {self.buf[-20:]}")
                self.cv.wait(left)


def cmd_ns(line):
    if "ok=1" not in line:
        raise RuntimeError(f"first command failed: {line}")
    return int(line.split("cmd_ns=")[1].split()[0])


# ---------------------------------------------------------------- Firecracker
class UHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


class FcVm:
    def __init__(self, fc, work, name):
        self.sock = os.path.join(work, f"{name}.sock")
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        cpu = os.environ.get("BENCH_CPU")
        argv = ([ "taskset", "-c", cpu] if cpu else []) + [fc, "--api-sock", self.sock]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT)
        self.out = Lines(self.p.stdout)
        for _ in range(2000):
            if os.path.exists(self.sock):
                break
            time.sleep(0.0005)

    def api(self, method, path, body):
        for attempt in range(200):
            try:
                c = UHTTP(self.sock)
                c.request(method, path, json.dumps(body), {"Content-Type": "application/json"})
                r = c.getresponse()
                data = r.read()
                c.close()
                if r.status >= 300:
                    raise RuntimeError(f"{method} {path}: {r.status} {data[:300]!r}")
                return
            except (ConnectionRefusedError, FileNotFoundError):
                time.sleep(0.001)
        raise RuntimeError(f"{method} {path}: socket never came up")

    def trigger(self):
        self.p.stdin.write(b"go\n")
        self.p.stdin.flush()

    def kill(self):
        if self.p.poll() is None:
            self.p.kill()
        self.p.wait()
        if os.path.exists(self.sock):
            os.unlink(self.sock)


def fc_bench(a, tag):
    work = tempfile.mkdtemp(prefix="snapfc-", dir=a.snap_dir)
    rfs = tempfile.mkdtemp(prefix="snaprfs-")
    subprocess.run(["cp", "-a", "--one-file-system", a.rootfs + "/.", rfs], check=True)
    shutil.copy(a.snap_bench, os.path.join(rfs, "snap_bench"))
    open(os.path.join(rfs, ".snapvm"), "w").close()
    for d in ("proc", "dev", "tmp", "ws"):
        os.makedirs(os.path.join(rfs, d), exist_ok=True)
    img = os.path.join(work, "rootfs.ext4")
    mb = int(subprocess.check_output(["du", "-sm", rfs]).split()[0]) + 256
    subprocess.run(["truncate", "-s", f"{mb}M", img], check=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", rfs, img], check=True)
    shutil.rmtree(rfs)
    # Guest RAM: tmpfs workspace + RSS + kernel/page-cache headroom.
    mem = int((a.size + a.rss) * 1.25) + 512
    boot = (f"console=ttyS0 quiet reboot=k panic=1 pci=off root=/dev/vda ro init=/snap_bench "
            f"-- hold {a.size} {a.rss} {tag} -")
    ver = subprocess.check_output([a.fc, "--version"]).decode().splitlines()[0]
    log(tag, f"{ver} kernel={os.path.basename(a.vmlinux)} vcpu=1 mem={mem}MiB images={a.snap_dir}")
    v = FcVm(a.fc, work, "boot")
    v.api("PUT", "/boot-source", {"kernel_image_path": a.vmlinux, "boot_args": boot})
    v.api("PUT", "/drives/rootfs", {"drive_id": "rootfs", "path_on_host": img,
                                    "is_root_device": True, "is_read_only": True})
    v.api("PUT", "/machine-config", {"vcpu_count": 1, "mem_size_mib": mem})
    v.api("PUT", "/actions", {"action_type": "InstanceStart"})
    v.out.wait("ready", 600)
    n = 0
    for i in range(a.samples + 1):
        snap, memf = os.path.join(work, f"s{i}.snap"), os.path.join(work, f"s{i}.mem")
        t0 = ns()
        v.api("PATCH", "/vm", {"state": "Paused"})
        v.api("PUT", "/snapshot/create", {"snapshot_type": "Full", "snapshot_path": snap,
                                          "mem_file_path": memf})
        t1 = ns()
        v.kill()
        load = {"snapshot_path": snap, "mem_backend": {"backend_type": "File", "backend_path": memf},
                "resume_vm": True}
        t2 = ns()
        A = FcVm(a.fc, work, f"a{i}")
        A.api("PUT", "/snapshot/load", load)
        t3 = ns()
        B = FcVm(a.fc, work, f"b{i}")
        B.api("PUT", "/snapshot/load", load)
        t4 = ns()
        A.trigger()
        line, _ = A.out.wait("restored", 600)
        t5 = ns()
        c = cmd_ns(line)
        A.kill()
        if i:
            emit(tag, a.size, i - 1, t1 - t0, t3 - t2, t4 - t3, t5 - t2, c)
            n += 1
        # B's guest memory is mapped from the image; keep it until B is gone.
        prev = getattr(v, "files", [])
        v, v.files = B, [snap, memf]
        for f in prev:
            os.unlink(f)
    v.kill()
    shutil.rmtree(work)
    return n


# --------------------------------------------------------------------- gVisor
def oci_bundle(a, root, trigger_dir, tag):
    b = tempfile.mkdtemp(prefix="snapoci-")
    spec = {
        "ociVersion": "1.0.2",
        "process": {"args": ["/snap_bench", "hold", str(a.size), str(a.rss), tag, "/trig/go",
                             "/ws/snapws"],
                    "cwd": "/", "env": ["PATH=/usr/bin:/bin"], "user": {"uid": 0, "gid": 0}},
        "root": {"path": root, "readonly": False},
        "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"},
                   {"destination": "/ws", "type": "tmpfs", "source": "tmpfs"},
                   {"destination": "/trig", "type": "bind", "source": trigger_dir,
                    "options": ["rbind", "rw"]}],
        "linux": {"namespaces": [{"type": t} for t in ("pid", "ipc", "uts", "mount")]},
    }
    json.dump(spec, open(os.path.join(b, "config.json"), "w"))
    return b


def gvisor_bench(a, tag):
    work = tempfile.mkdtemp(prefix="snapgv-", dir=a.snap_dir)
    root = tempfile.mkdtemp(prefix="snapgvroot-")
    subprocess.run(["cp", "-a", "--one-file-system", a.rootfs + "/.", root], check=True)
    shutil.copy(a.snap_bench, os.path.join(root, "snap_bench"))
    for d in ("ws", "trig", "proc"):
        os.makedirs(os.path.join(root, d), exist_ok=True)
    state = tempfile.mkdtemp(prefix="snapgvstate-")
    rs = [a.runsc, "--root", state, "--platform", a.platform, "--network", "none"]
    if os.geteuid() != 0:
        rs.append("--rootless")
    ver = subprocess.check_output([a.runsc, "--version"]).decode().splitlines()[0]
    log(tag, f"{ver} platform={a.platform} images={a.snap_dir}")
    trig = {}

    def start(cid, restore_from=None):
        trig[cid] = tempfile.mkdtemp(prefix="snaptrig-")
        b = oci_bundle(a, root, trig[cid], tag)
        argv = rs + (["restore", "--image-path", restore_from] if restore_from else ["run"]) + \
            ["--bundle", b, cid]
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
        return p, Lines(p.stdout)

    def rm(cid, p):
        subprocess.run(rs + ["kill", cid, "KILL"], capture_output=True)
        subprocess.run(rs + ["delete", "--force", cid], capture_output=True)
        p.wait()

    cur, (p, out) = "v0", start("v0")
    out.wait("ready", 600)
    n = 0
    for i in range(a.samples + 1):
        imgdir = os.path.join(work, f"img{i}")
        os.makedirs(imgdir)
        t0 = ns()
        subprocess.run(rs + ["checkpoint", "--image-path", imgdir, cur], check=True,
                       capture_output=True)
        t1 = ns()
        rm(cur, p)
        # `runsc restore` (foreground) returns when the container exits, so
        # "thaw" ends when the restored sandbox is running: `runsc state`.
        def restored(cid):
            q = start(cid, imgdir)
            while True:
                st = subprocess.run(rs + ["state", cid], capture_output=True, text=True)
                if st.returncode == 0 and '"running"' in st.stdout:
                    return q
                if q[0].poll() is not None:
                    raise RuntimeError(f"restore {cid} failed: {q[1].buf[-10:]}")
                time.sleep(0.0005)
        t2 = ns()
        pa, oa = restored(f"a{i}")
        t3 = ns()
        pb, ob = restored(f"b{i}")
        t4 = ns()
        open(os.path.join(trig[f"a{i}"], "go"), "w").close()
        line, _ = oa.wait("restored", 600)
        t5 = ns()
        c = cmd_ns(line)
        rm(f"a{i}", pa)
        if i:
            emit(tag, a.size, i - 1, t1 - t0, t3 - t2, t4 - t3, t5 - t2, c)
            n += 1
        shutil.rmtree(imgdir)
        cur, p, out = f"b{i}", pb, ob
    rm(cur, p)
    shutil.rmtree(work)
    shutil.rmtree(state, ignore_errors=True)
    subprocess.run(["rm", "-rf", root])
    return n


# ----------------------------------------------------------------------- CRIU
def criu_bench(a, tag):
    criu = shutil.which("criu")
    if not criu:
        log(tag, f"snap_{a.size}m criu unavailable: no Linux-native row")
        return 0
    if os.geteuid() != 0:
        log(tag, f"snap_{a.size}m criu needs root: no Linux-native row")
        return 0
    log(tag, subprocess.check_output([criu, "--version"]).decode().splitlines()[0])
    chk = subprocess.run([criu, "check"], capture_output=True, text=True)
    if chk.returncode != 0 and "CAP_" in chk.stderr + chk.stdout:
        why = (chk.stderr or chk.stdout).strip().splitlines()[:1]
        log(tag, f"snap_{a.size}m criu unavailable (criu check failed: {' '.join(why)}): no Linux-native row")
        return 0
    work = tempfile.mkdtemp(prefix="snapcriu-", dir=a.snap_dir)
    wsroot = tempfile.mkdtemp(prefix="snapws-", dir="/dev/shm")
    trigd = tempfile.mkdtemp(prefix="snaptrig-")
    outp = os.path.join(work, "out.log")
    import atexit  # images + workspaces are GBs in /dev/shm: free them on failure too
    for d in (work, wsroot, trigd):
        atexit.register(shutil.rmtree, d, True)

    def spawn():
        spawn.k = getattr(spawn, "k", 0) + 1  # fresh workspace: restored trees keep theirs
        f = open(outp, "ab")
        return subprocess.Popen(["setsid", a.snap_bench, "hold", str(a.size), str(a.rss), tag,
                                 os.path.join(trigd, "go"), os.path.join(wsroot, f"snapws{spawn.k}")],
                                stdin=subprocess.DEVNULL, stdout=f, stderr=f)

    def wait_line(needle, start):
        end = time.monotonic() + 600
        while time.monotonic() < end:
            lines = open(outp, errors="replace").read().splitlines()
            for j in range(start, len(lines)):
                if needle in lines[j]:
                    return lines[j], j + 1
            if needle == "ready" and p is not None and p.poll() is not None:
                break  # holder exited before ready
            time.sleep(0.0005)
        tail = open(outp, errors="replace").read().splitlines()[-8:]
        raise RuntimeError(f"timeout waiting for {needle!r} (holder rc={p.poll() if p else None}): " + " | ".join(tail))

    p = spawn()

    # Subreaper: the dumped tree's grandchildren reparent to us, and must be
    # reaped (not left as zombies) or restore cannot recreate their pids.
    import ctypes
    ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER

    def reap_orphans():
        end = time.monotonic() + 10
        while time.monotonic() < end:
            try:
                wp, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return
            if wp == 0:
                # live children left: only the restored trees (detached by
                # criu -d, not ours) or a holder still dying
                time.sleep(0.001)
                if not any(os.path.exists(f"/proc/{c}") and open(f"/proc/{c}/stat").read().split(") ")[1][0] == "Z"
                           for c in children()):
                    return

    def children():
        me = str(os.getpid())
        try:
            return [int(c) for c in open(f"/proc/{me}/task/{me}/children").read().split()]
        except OSError:
            return []
    def crun(*args):
        img = args[args.index("-D") + 1]
        r = subprocess.run([criu, *args, "-o", "criu.log"], capture_output=True, text=True)
        if r.returncode:
            lg = os.path.join(img, "criu.log")
            errs = [ln for ln in (open(lg, errors="replace").read().splitlines() if os.path.exists(lg) else [])
                    if "Error" in ln or "rror (" in ln][-6:]
            raise RuntimeError(f"criu {args[0]} rc={r.returncode}: " + " | ".join(errs or [r.stderr.strip()]))

    _, pos = wait_line("ready", 0)
    pid = p.pid
    n = 0
    for i in range(a.samples + 1):
        img = os.path.join(work, f"img{i}")
        os.makedirs(img)
        t0 = ns()
        crun("dump", "-t", str(pid), "-D", img, "--shell-job", "--file-locks")
        t1 = ns()
        if p is not None:
            p.wait(10)  # reap the dumped holder so restore can reuse its pid
            p = None
        reap_orphans()
        t2 = ns()
        pf = os.path.join(img, "pid")
        crun("restore", "-D", img, "--shell-job", "-d", "--pidfile", pf)
        t3 = ns()
        open(os.path.join(trigd, "go"), "w").close()
        line, pos = wait_line("restored", pos)
        t5 = ns()
        os.unlink(os.path.join(trigd, "go"))
        reap_orphans()  # the restored tree exits after its command
        shutil.rmtree(os.path.join(wsroot, f"snapws{spawn.k}"), ignore_errors=True)
        c = cmd_ns(line)
        if i:
            # fork: a second concurrent restore would reuse the same pids.
            emit(tag, a.size, i - 1, t1 - t0, t3 - t2, None, t5 - t2, c)
            n += 1
        shutil.rmtree(img)
        p = spawn()  # next V: a fresh holder (CRIU restores cannot fork)
        _, pos = wait_line("ready", pos)
        pid = p.pid
    subprocess.run(["kill", "-9", str(pid)])
    shutil.rmtree(work)
    shutil.rmtree(wsroot)
    return n


def emit(tag, size, i, freeze, thaw, fork, first, cmd):
    for k, v in (("freeze", freeze), ("thaw", thaw), ("fork", fork), ("first_cmd", first),
                 ("cmd", cmd)):
        if v is not None:
            print(f"[{tag}] snap_{size}m_{k} sample={i} rc=0 ns={v}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("system", choices=["fc", "gvisor", "criu"])
    ap.add_argument("rootfs")
    ap.add_argument("snap_bench")
    ap.add_argument("size", type=int)
    ap.add_argument("rss", type=int)
    ap.add_argument("samples", type=int)
    ap.add_argument("--fc")
    ap.add_argument("--vmlinux")
    ap.add_argument("--runsc")
    ap.add_argument("--platform", default="systrap")
    ap.add_argument("--snap-dir", default=os.environ.get("SNAP_DIR", "/dev/shm"))
    a = ap.parse_args()
    a.rootfs, a.snap_bench = os.path.realpath(a.rootfs), os.path.realpath(a.snap_bench)
    tag = {"fc": "fc-snap", "gvisor": f"gvisor-{a.platform}-snap", "criu": "linux-snap"}[a.system]
    t = ns()
    n = {"fc": fc_bench, "gvisor": gvisor_bench, "criu": criu_bench}[a.system](a, tag)
    log(tag, f"snap_{a.size}m done n={n} wall_s={(ns() - t) / 1e9:.1f}")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001 - report and fail the run
        print(f"[snap-bench-host] FAILED: {e}", file=sys.stderr, flush=True)
        sys.exit(1)
