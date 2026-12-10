#!/usr/bin/env python3
"""Exhaustive crash-state model check of the production snapshot store.

Runs the unmodified functions of scripts/xboot_store.py (publish, read,
restore_digest) against a simulated POSIX filesystem with an explicit
durability model, injects a crash before every filesystem mutation, and then
enumerates every durable state the model permits after that crash.

Durability model (conservative per POSIX, weaker than ext4 data=ordered):
  * File contents become durable only at fsync of that file. After a crash an
    unsynced file holds either its last fsynced bytes (empty if never synced)
    or its current bytes.
  * Directory entry changes (create, link, rename, unlink, mkdir) become
    durable only at fsync of that directory. After a crash each directory
    independently retains its last fsynced entries plus any prefix of its
    later entry operations. Each single operation (rename included) is atomic.
  * The parent of the store root exists durably (documented precondition).
Locks are not modelled: one writer at a time (flock serialisation is checked
by scripts/test-xboot-store.py with real processes).

Properties, for every crash point and every permitted durable state:
  P1 no torn publish: recovery `read(root, ws)` returns exactly the last
     acknowledged bytes or the in-flight bytes, never other bytes, a malformed
     head or a digest mismatch.
  P2 acknowledged durability: once publish returned, every crash recovers the
     new bytes.
  P3 recovery liveness: from every recovered state, retrying the same publish
     with the original expected head succeeds and is then read back.
  P4 restore atomicity: an interrupted restore_digest leaves the destination
     with its previous bytes or the complete verified object.
With no prior head, P1 also allows FileNotFoundError (nothing acknowledged).

`--mutants` also applies source mutations that each must produce a violation,
so a vacuous model or checker cannot pass.
"""
import argparse
import io
import itertools
import re
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = (HERE / 'xboot_store.py').read_text()


class Crash(BaseException):
    pass


class Inode:
    def __init__(self, kind):
        self.kind = kind
        self.data = bytearray()
        self.synced = b''
        self.entries = {}
        self.synced_entries = {}
        self.pending = []


class FS:
    def __init__(self):
        self.top = Inode('dir')
        base = Inode('dir')
        self.top.entries = {'base': base}
        self.top.synced_entries = dict(self.top.entries)
        self.fds = {}
        self.counter = 0
        self.steps = 0
        self.crash_at = None
        self.log = None

    def step(self):
        if self.crash_at is not None and self.steps == self.crash_at:
            raise Crash()
        self.steps += 1

    def walk(self, path):
        parts = [p for p in str(path).split('/') if p]
        node = self.top
        for p in parts:
            if node.kind != 'dir' or p not in node.entries:
                raise FileNotFoundError(str(path))
            node = node.entries[p]
        return node

    def parent_and_name(self, path):
        s = str(path).rstrip('/')
        head, _, name = s.rpartition('/')
        d = self.walk(head or '/')
        if d.kind != 'dir':
            raise NotADirectoryError(head)
        return d, name

    def dir_op(self, d, op):
        self.step()
        if getattr(self, "log", None) is not None:
            self.log.append(('dir', d, op))
        d.pending.append(op)
        apply_op(d.entries, op)

    def create(self, path):
        d, name = self.parent_and_name(path)
        if name in d.entries:
            raise FileExistsError(str(path))
        ino = Inode('file')
        self.dir_op(d, ('set', name, ino))
        return ino

    # Crash recovery -----------------------------------------------------
    def durable_states(self, limit=200000):
        dirs, files, seen = [], [], set()

        def collect(node):
            if id(node) in seen:
                return
            seen.add(id(node))
            if node.kind == 'dir':
                dirs.append(node)
                for child in list(node.synced_entries.values()) + [op[2] for op in node.pending if op[0] == 'set']:
                    collect(child)
            else:
                files.append(node)
        collect(self.top)
        dir_choices = [range(len(d.pending) + 1) for d in dirs]
        file_choices = [(bytes(f.synced),) if bytes(f.synced) == bytes(f.data) else (bytes(f.synced), bytes(f.data)) for f in files]
        count = 0
        for dpick in itertools.product(*dir_choices):
            for fpick in itertools.product(*file_choices):
                count += 1
                if count > limit:
                    raise RuntimeError('durable state space exceeds limit')
                yield self.rebuild(dirs, dpick, files, fpick)

    def rebuild(self, dirs, dpick, files, fpick):
        fs = FS.__new__(FS)
        fs.fds, fs.counter, fs.steps, fs.crash_at = {}, self.counter, 0, None
        fmap = {id(f): c for f, c in zip(files, fpick)}
        dmap = {id(d): n for d, n in zip(dirs, dpick)}
        clones = {}

        def clone(node):
            if id(node) in clones:
                return clones[id(node)]
            new = Inode(node.kind)
            clones[id(node)] = new
            if node.kind == 'file':
                new.data = bytearray(fmap[id(node)])
                new.synced = bytes(new.data)
            else:
                entries = dict(node.synced_entries)
                for op in node.pending[:dmap[id(node)]]:
                    apply_op(entries, op)
                new.entries = {k: clone(v) for k, v in entries.items()}
                new.synced_entries = dict(new.entries)
            return new
        fs.top = clone(self.top)
        return fs


def apply_op(entries, op):
    if op[0] == 'set':
        entries[op[1]] = op[2]
    elif op[0] == 'del':
        entries.pop(op[1], None)
    elif op[0] == 'move':
        entries[op[2]] = entries.pop(op[1])


class Handle:
    def __init__(self, fs, ino, name, writable):
        self.fs, self.ino, self.name, self.writable, self.pos = fs, ino, name, writable, 0
        fs.counter += 1
        self.fd = 1000 + fs.counter
        fs.fds[self.fd] = ino

    def read(self, n=-1):
        data = bytes(self.ino.data)
        end = len(data) if n is None or n < 0 else self.pos + n
        out = data[self.pos:end]
        self.pos += len(out)
        return out

    def write(self, b):
        assert self.writable
        self.fs.step()
        self.ino.data[self.pos:self.pos + len(b)] = b
        self.pos += len(b)
        return len(b)

    def flush(self):
        pass

    def fileno(self):
        return self.fd

    def close(self):
        self.fs.fds.pop(self.fd, None)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def make_env(fs):
    class FakePath:
        def __init__(self, s):
            s = str(s)
            self.s = '/' + '/'.join(p for p in s.split('/') if p)

        def __truediv__(self, other):
            return FakePath(self.s + '/' + str(other))

        @property
        def parent(self):
            return FakePath(self.s.rpartition('/')[0] or '/')

        @property
        def name(self):
            return self.s.rpartition('/')[2]

        def __fspath__(self):
            return self.s

        __str__ = __fspath__

        def __eq__(self, o):
            return isinstance(o, FakePath) and o.s == self.s

        def __hash__(self):
            return hash(self.s)

        def open(self, mode='r'):
            if mode == 'rb':
                ino = fs.walk(self)
                if ino.kind != 'file':
                    raise IsADirectoryError(self.s)
                return Handle(fs, ino, self.s, False)
            if mode == 'ab':
                try:
                    ino = fs.walk(self)
                except FileNotFoundError:
                    ino = fs.create(self)
                h = Handle(fs, ino, self.s, True)
                h.pos = len(ino.data)
                return h
            if mode == 'wb':
                try:
                    ino = fs.walk(self)
                    fs.step()
                    ino.data = bytearray()
                except FileNotFoundError:
                    ino = fs.create(self)
                return Handle(fs, ino, self.s, True)
            raise ValueError(mode)

        def mkdir(self, mode=0o777, exist_ok=False):
            d, name = fs.parent_and_name(self)
            if name in d.entries:
                if exist_ok and d.entries[name].kind == 'dir':
                    return
                raise FileExistsError(self.s)
            fs.dir_op(d, ('set', name, Inode('dir')))

        def unlink(self, missing_ok=False):
            d, name = fs.parent_and_name(self)
            if name not in d.entries:
                if missing_ok:
                    return
                raise FileNotFoundError(self.s)
            fs.dir_op(d, ('del', name))

        def exists(self):
            try:
                fs.walk(self)
                return True
            except FileNotFoundError:
                return False

    fake_os = types.SimpleNamespace(O_RDONLY=0, O_DIRECTORY=0x10000)

    def os_open(path, flags):
        ino = fs.walk(path)
        fs.counter += 1
        fd = 1000 + fs.counter
        fs.fds[fd] = ino
        return fd

    def os_fsync(fd):
        ino = fs.fds[fd]
        fs.step()
        if getattr(fs, "log", None) is not None:
            fs.log.append(('fsync', ino))
        if ino.kind == 'dir':
            ino.synced_entries = dict(ino.entries)
            ino.pending = []
        else:
            ino.synced = bytes(ino.data)

    def os_close(fd):
        fs.fds.pop(fd)

    def same_dir(src, dst):
        sd, sn = fs.parent_and_name(src)
        dd, dn = fs.parent_and_name(dst)
        if sd is not dd:
            raise AssertionError('model supports same-directory link/rename only')
        if sn not in sd.entries:
            raise FileNotFoundError(str(src))
        return sd, sn, dn

    def os_link(src, dst):
        d, sn, dn = same_dir(src, dst)
        if dn in d.entries:
            raise FileExistsError(str(dst))
        fs.dir_op(d, ('set', dn, d.entries[sn]))

    def os_replace(src, dst):
        d, sn, dn = same_dir(src, dst)
        fs.dir_op(d, ('move', sn, dn))

    fake_os.open, fake_os.fsync, fake_os.close = os_open, os_fsync, os_close
    fake_os.link, fake_os.replace = os_link, os_replace

    def named_temporary_file(dir, prefix, delete):
        assert not delete
        fs.counter += 1
        path = FakePath(dir) / f'{prefix}{fs.counter}'
        ino = fs.create(path)
        return Handle(fs, ino, path.s, True)

    fake_tempfile = types.SimpleNamespace(NamedTemporaryFile=named_temporary_file)
    fake_fcntl = types.SimpleNamespace(LOCK_SH=1, LOCK_EX=2, flock=lambda f, op: None)
    return FakePath, fake_os, fake_tempfile, fake_fcntl


def load_store(source, fs):
    mod = types.ModuleType('xboot_store_model')
    exec(compile(source, 'xboot_store.py', 'exec'), mod.__dict__)
    FakePath, fake_os, fake_tempfile, fake_fcntl = make_env(fs)
    mod.os, mod.tempfile, mod.fcntl, mod.Path = fake_os, fake_tempfile, fake_fcntl, FakePath
    return mod, FakePath


ROOT = '/base/store'
OLD, NEW = b'old snapshot', b'new snapshot bytes'


def outcome(source, fs, action):
    """Run action against fs, return ('ok', value) or ('err', exc)."""
    store, P = load_store(source, fs)
    try:
        return ('ok', action(store, P(ROOT)))
    except Crash:
        raise
    except Exception as e:  # noqa: BLE001 - classified by caller
        return ('err', e)


def settle(fs):
    """Durable-only view with no crash: every state after a sync barrier."""
    return list(fs.durable_states())


def check_publish(source, prior, violations, stats):
    base = FS()
    expected = None
    if prior is not None:
        store, P = load_store(source, base)
        expected = store.publish(P(ROOT), 'ws', prior)
        # The acknowledged prior must itself survive any crash. Take every
        # durable state of it as a starting point.
    starts = settle(base) if prior is not None else [base]
    for si, start in enumerate(starts):
        if prior is not None:
            got = outcome(source, start, lambda s, r: s.read(r, 'ws'))
            if got != ('ok', prior):
                violations.append(f'prior ack lost before new publish (start {si}): {got}')
                continue
        k = 0
        while True:
            fs = clone_fs(start)
            fs.crash_at = k
            store, P = load_store(source, fs)
            acked = False
            try:
                store.publish(P(ROOT), 'ws', NEW, expected)
                acked = True
            except Crash:
                pass
            fs.crash_at = None
            for state in fs.durable_states():
                stats['states'] += 1
                got = outcome(source, state, lambda s, r: s.read(r, 'ws'))
                allowed = [('ok', NEW)] if acked else [('ok', NEW), ('ok', prior) if prior is not None else None]
                ok = got in allowed or (not acked and prior is None and got[0] == 'err' and isinstance(got[1], FileNotFoundError))
                if not ok:
                    violations.append(f'prior={prior!r} crash@{k} acked={acked}: read -> {got!r}')
                    continue
                retry = outcome(source, state, lambda s, r: (s.publish(r, 'ws', NEW, expected), s.read(r, 'ws')))
                if retry[0] != 'ok' or retry[1][1] != NEW:
                    violations.append(f'prior={prior!r} crash@{k}: retry -> {retry!r}')
            stats['crash_points'] += 1
            if acked:
                break
            k += 1


def check_restore(source, violations, stats):
    base = FS()
    store, P = load_store(source, base)
    digest = store.publish(P(ROOT), 'ws', NEW)
    dest = P('/base/dest')
    with dest.open('wb') as f:
        f.write(OLD)
        base_os = store.os
        base_os.fsync(f.fileno())
    base_os.fsync(base_os.open('/base', 0))
    k = 0
    while True:
        fs = clone_fs(base)
        fs.crash_at = k
        store, P = load_store(source, fs)
        done = False
        try:
            store.restore_digest(P(ROOT), digest, P('/base/dest'))
            done = True
        except Crash:
            pass
        fs.crash_at = None
        for state in fs.durable_states():
            stats['states'] += 1
            got = outcome(source, state, lambda s, r: bytes(s.Path('/base/dest').open('rb').read()))
            allowed = [('ok', NEW)] if done else [('ok', NEW), ('ok', OLD)]
            if got not in allowed:
                violations.append(f'restore crash@{k} done={done}: dest -> {got!r}')
        stats['crash_points'] += 1
        if done:
            break
        k += 1


def clone_fs(fs):
    """Exact copy of the current (volatile and durable) state."""
    dirs, files, seen = [], [], set()

    def collect(node):
        if id(node) in seen:
            return
        seen.add(id(node))
        (dirs if node.kind == 'dir' else files).append(node)
        if node.kind == 'dir':
            for c in list(node.entries.values()) + list(node.synced_entries.values()) + [op[2] for op in node.pending if op[0] == 'set']:
                collect(c)
    collect(fs.top)
    memo = {}

    def cl(node):
        if id(node) in memo:
            return memo[id(node)]
        n = Inode(node.kind)
        memo[id(node)] = n
        n.data, n.synced = bytearray(node.data), node.synced
        n.entries = {k: cl(v) for k, v in node.entries.items()}
        n.synced_entries = {k: cl(v) for k, v in node.synced_entries.items()}
        n.pending = [tuple(cl(x) if isinstance(x, Inode) else x for x in op) for op in node.pending]
        return n
    new = FS.__new__(FS)
    new.top, new.fds, new.counter, new.steps, new.crash_at = cl(fs.top), {}, fs.counter, 0, None
    return new


MODEL = HERE.parent / 'crates/kernel/src/durable_publish.rs'


def model_steps():
    """`publish_steps()` of the Verus crash-state model."""
    text = MODEL.read_text()
    body = re.search(r'fn publish_steps\(\) -> Seq<Step> \{\s*seq!\[([^\]]*)\]', text)
    if not body:
        raise SystemExit(f'[store-crash] FAIL cannot parse publish_steps() in {MODEL}')
    return re.findall(r'Step::(\w+)', body.group(1))


def publish_trace(source, prior):
    """Durability-relevant operations of one uninterrupted production publish,
    named as the Verus model's steps."""
    fs = FS()
    store, P = load_store(source, fs)
    expected = store.publish(P(ROOT), 'ws', prior) if prior is not None else None
    fs.log = []
    store.publish(P(ROOT), 'ws', NEW, expected)
    objects, heads = fs.walk(ROOT + '/objects'), fs.walk(ROOT + '/heads')
    where, names = {}, []
    for ev in fs.log:
        if ev[0] == 'dir':
            d, op = ev[1], ev[2]
            if d is not objects and d is not heads:
                continue
            kind = 'Obj' if d is objects else 'Head'
            if op[0] == 'set' and op[1].startswith('.stage-'):
                where[id(op[2])] = kind
                names.append('Stage' + kind)
            elif op[0] == 'del' and op[1].startswith('.stage-'):
                continue
            elif kind == 'Obj' and op[0] == 'set':
                names.append('LinkObj')
            elif kind == 'Head' and op[0] == 'move':
                names.append('ReplaceHead')
            elif kind == 'Head' and op[0] == 'del':
                names.append('UnlinkHead')
            elif kind == 'Head' and op[0] == 'set':
                names.append('LinkHead')
            else:
                names.append(f'unmodelled:{kind}:{op[0]}')
        else:
            ino = ev[1]
            if ino is objects:
                names.append('SyncObjDir')
            elif ino is heads:
                names.append('SyncHeadDir')
            elif id(ino) in where:
                names.append('Fsync' + where[id(ino)])
    return names


def check_model_binding(source):
    """The Verus model (durable_publish.rs) proves the step order it lists;
    require that order to be exactly what production executes."""
    want, bad = model_steps(), []
    for prior in (None, OLD):
        got = publish_trace(source, prior)
        if got != want:
            bad.append(f'prior={prior!r}: production {got} != model {want}')
    return bad


def run(source):
    violations, stats = [], {'crash_points': 0, 'states': 0}
    check_publish(source, None, violations, stats)
    check_publish(source, OLD, violations, stats)
    check_restore(source, violations, stats)
    return violations, stats


MUTANTS = [
    ('staged record not fsynced', '            f.flush()\n            os.fsync(f.fileno())\n', '            f.flush()\n'),
    ('object directory not synced before head', '        syncdir(objects)\n        if old != digest:', '        if old != digest:'),
    ('head directory not synced before ack', '        syncdir(head.parent)  # Also on retry', '        pass  # Also on retry'),
    ('non-atomic head replacement', '                os.replace(tmp, head)\n',
     '                head.unlink(missing_ok=True)\n                os.link(tmp, head)\n'),
    ('restore destination not synced', '        os.replace(tmp, destination)\n        syncdir(destination.parent)\n',
     '        os.replace(tmp, destination)\n'),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--mutants', action='store_true', help='also require every source mutant to be caught')
    args = ap.parse_args()
    violations, stats = run(SOURCE)
    print(f'[store-crash] production: {stats["crash_points"]} crash points, {stats["states"]} durable states, {len(violations)} violations')
    for v in violations[:20]:
        print('  VIOLATION', v)
    fail = bool(violations)
    bind = check_model_binding(SOURCE)
    if bind:
        for b in bind:
            print('[store-crash] FAIL model binding', b)
        fail = True
    else:
        print(f'[store-crash] production publish order matches Verus durable_publish.rs ({len(model_steps())} steps)')
    if args.mutants:
        for name, old, new in MUTANTS:
            if SOURCE.count(old) != 1:
                print(f'[store-crash] FAIL mutant {name!r}: pattern not found exactly once')
                fail = True
                continue
            mv, ms = run(SOURCE.replace(old, new))
            mb = check_model_binding(SOURCE.replace(old, new))
            if name != 'restore destination not synced' and not mb:
                print(f'[store-crash] FAIL mutant {name!r}: publish order still matches the Verus model')
                fail = True
            if mv:
                print(f'[store-crash] killed mutant: {name} ({len(mv)} violations, e.g. {mv[0]})')
            else:
                print(f'[store-crash] FAIL mutant survived: {name}')
                fail = True
    sys.exit(1 if fail else 0)


if __name__ == '__main__':
    main()
