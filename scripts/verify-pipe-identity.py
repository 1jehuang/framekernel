#!/usr/bin/env python3
"""Fail closed on changes to the Rust wiring assumed by WorkerPipes.

Source tripwire, not a Rust parser. Assumes rustfmt layout, ordinary direct
struct construction (no generated code), and faithful Arc/FD/lock primitives.
Review changed functions before refreshing any fingerprints, even on refactors.
"""
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

SRC = Path(__file__).resolve().parents[1] / 'crates/kernel/src'
ABI = 'linux_abi.rs'
LIVE = 'linux_abi/tasks/live_snapshot.rs'
IMAGE = 'linux_abi/tasks/live_snapshot/image_io.rs'


class Drift(Exception):
    pass


def inventory(path, text):
    # Count references too: a struct update (..old), type alias, shorthand
    # field or subsequent serial write need not look like a field initializer.
    names = 'PipeBuf|LiveSnapshot|PIPE_SERIAL|fresh_pipe_floor'
    if path == ABI or path.startswith('linux_abi/'):
        names += '|serial'
    code = re.sub(r'(?m)^[ \t]*//.*$', '', text)
    return Counter(re.findall(rf'\b(?:{names})\b', code))


def function(text, name):
    pattern = rf'(?ms)^(?P<indent> *)(?:pub(?:\([^\n)]*\))? )?fn {name}\(.*?^(?P=indent)}}$'
    matches = list(re.finditer(pattern, text))
    if len(matches) != 1:
        raise Drift(f'expected one function {name}')
    return matches[0][0]


def pin(text, fragment):
    if ' '.join(text.split()).count(' '.join(fragment.split())) != 1:
        raise Drift(f'review {fragment}')


def check(files):
    expected = {
        ABI: dict(PipeBuf=9, PIPE_SERIAL=2, serial=3),
        LIVE: dict(LiveSnapshot=5, PIPE_SERIAL=1, fresh_pipe_floor=4, serial=2),
        IMAGE: dict(PipeBuf=2, LiveSnapshot=2, serial=1, fresh_pipe_floor=1),
        'linux_abi/pipe_transfer.rs': dict(PipeBuf=2),
    }
    for path in files.keys() | expected.keys():
        actual = inventory(path, files.get(path, ''))
        if actual != expected.get(path, {}):
            raise Drift(f'{path}: unexpected identity inventory {dict(actual)}')

    abi, live, image = files[ABI], files[LIVE], files[IMAGE]
    pin(abi, 'static PIPE_SERIAL: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);')
    pin(abi, 'struct PipeBuf { serial: u64,')
    zero = 'let buf = Arc::new(pipe_wake::PipeCell::new(PipeBuf { serial: 0, data:'
    pin(function(abi, 'detach_snapshot_fds'), zero + ' if is_write && !internal {')
    pin(function(image, 'objects_from_blob'),
        'OBJ_PIPE => { let token = Arc::new(()); ' + zero + ' data.iter().copied().collect(),')
    pin(function(image, 'import_inner'), '''snaps.entries.insert( id, Box::new(LiveSnapshot {
        proc: root, regs: root_regs, pml4: root_pml4, vfs: workspace.snapshot(),
        frozen_mono_ns: mono_ns, fresh_pipe_floor: None, owner: cur.pid,''')
    pin(function(live, 'insert'), 'frozen_mono_ns: marker, fresh_pipe_floor: None,')
    pin(function(live, 'freeze'), 'fresh_pipe_floor: Some(PIPE_SERIAL.fetch_add(0, Ordering::AcqRel)),')

    # Whole functions, not isolated positive matches: a shadow binding or
    # intervening reassignment could leave every checked expression intact.
    # create_pipe issues the old RMW value (0 on exhaustion) to both ends.
    # thaw resolves caller FDs, checks serials and Arc identity, clones those
    # exact ends and installs on member 1 slots 0/1 after severing externals.
    # finish_thaw must run that preparation before publishing the same tree.
    for text, name, digest in (
        (abi, 'create_pipe', '18eb5c8f6e6b4a4b7e420b93a187330dd9172c95c7e4ebc2cb78ce6d2c0e53ec'),
        (live, 'thaw', '0958df1ada0d4e1c393ad7759650a6258a1c024beb72f199524d102d35e17030'),
        (live, 'finish_thaw', '3c4087ae8dffa88ff0b9f9b8cc69b6a103226af6f37c639b5c955cfdad7c92b8'),
    ):
        if sha256(function(text, name).encode()).hexdigest() != digest:
            raise Drift(f'review entire {name} identity path')


def selftest(files):
    mutations = [
        (ABI, '.unwrap_or(0),\n            data: VecDeque::new()', '.unwrap_or(1),\n            data: VecDeque::new()'),
        (ABI, 'serial: 0,', 'serial: 1,'),
        (IMAGE, 'serial: 0,', 'serial: 1,'),
        (IMAGE, 'fresh_pipe_floor: None,', 'fresh_pipe_floor: Some(1),'),
        (LIVE, 'PIPE_SERIAL.fetch_add(0,', 'PIPE_SERIAL.fetch_add(1,'),
        (LIVE, 'cur.fds.get(input as usize)', 'cur.fds.get(output as usize)'),
        (LIVE, 'w.lock().serial;', 'r.0.lock().serial;'),
        (LIVE, 'Arc::ptr_eq(&r.0, w)', 'false'),
        (LIVE, 'Some((r.clone(), w.clone()))', 'None'),
        (LIVE, 'let Some(ns) = store.namespace_ids.allocate()',
         'let pipes = None; let Some(ns) = store.namespace_ids.allocate()'),
        (LIVE, 'let worker = &mut procs[1];', 'let worker = &mut procs[0];'),
        (LIVE, 'worker.fds.entry_mut(0)?', 'worker.fds.entry_mut(2)?'),
        (LIVE, 'worker.fds.entry_mut(1)?', 'worker.fds.entry_mut(2)?'),
        (LIVE, '*out = FdEntry::PipeWrite(w);', 'drop(w);'),
        (LIVE, 'if prepare(&mut tree).is_none()', 'if false'),
        ('linux_abi/new.rs', '', 'fn extra(p: PipeBuf) -> PipeBuf { PipeBuf { ..p } }'),
    ]
    for path, old, new in mutations:
        source = files.get(path, '')
        if source.count(old) != 1:
            raise Drift(f'stale mutation: {old}')
        try:
            check({**files, path: source.replace(old, new)})
        except Drift:
            continue
        raise Drift(f'accepted mutation in {path}: {new}')
    print(f'Rejected {len(mutations)} pipe identity mutations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args()
    sources = {p.relative_to(SRC).as_posix(): p.read_text() for p in SRC.rglob('*.rs')}
    try:
        check(sources)
        if args.selftest:
            selftest(sources)
    except Drift as error:
        raise SystemExit(f'Pipe identity: {error}')
    print('Worker pipe identity wiring OK')
