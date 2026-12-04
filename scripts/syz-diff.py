#!/usr/bin/env python3
"""Compare syz_driver records from rust-kernel and reference Linux serial logs.

usage: syz-diff.py <rk-serial.log> <linux-serial.log> [progs-dir] [--md out.md]

Per program it compares only normalized, deterministic facts:
  * `### call=N errno=E` (syzkaller -trace): errno per call (0 = success)
  * `LTP <case> PASS|FAIL|...`: per-case verdict (ltp_conform)
  * `SYZ END`: exit code / fatal signal / timeout
  * `SYZFS`: scratch-dir tree after the run (type, mode, size)
Pids, addresses and times never appear in these fields, so any difference is a
behavioral mismatch. Exits 0 always; prints a table and a summary line
`DIFF summary programs=P match=M mismatch=X rk_missing=R`.
"""
import os, re, sys

def parse(path):
    progs, cur = {}, None
    for raw in open(path, 'rb').read().decode('utf-8', 'replace').splitlines():
        line = raw.replace('\r', '')
        m = re.search(r'SYZ BEGIN (\S+)', line)
        if m:
            cur = m.group(1)
            progs[cur] = {'calls': {}, 'ltp': {}, 'end': None, 'fs': []}
            continue
        m = re.search(r'SYZ END (\S+) (.*)', line)
        if m and m.group(1) in progs:
            progs[m.group(1)]['end'] = m.group(2).strip()
            cur = None
            continue
        m = re.search(r'SYZFS (\S+) (.*)', line)
        if m and m.group(1) in progs:
            progs[m.group(1)]['fs'].append(m.group(2).strip())
            continue
        if cur is None:
            continue
        m = re.search(r'### call=(\d+) errno=(\d+)', line)
        if m:
            progs[cur]['calls'][int(m.group(1))] = int(m.group(2))
            continue
        m = re.search(r'\bLTP (\S+)\s+(PASS|FAIL|XFAIL|XPASS|SKIP)\b(.*)', line)
        if m and m.group(1) != 'summary':
            progs[cur]['ltp'][m.group(1)] = (m.group(2), m.group(3).strip()[:80])
    return progs

def call_names(progs_dir, name):
    if not progs_dir:
        return []
    p = os.path.join(progs_dir, name.removeprefix('syz') + '.syz')
    if not os.path.exists(p):
        return []
    out = []
    for l in open(p):
        l = l.strip()
        if not l or l.startswith('#'):
            continue
        m = re.match(r'(?:r\d+ = )?([\w$]+)\(', l)
        out.append(m.group(1) if m else l[:30])
    return out

ERR = {0: 'ok', 1: 'EPERM', 2: 'ENOENT', 3: 'ESRCH', 4: 'EINTR', 5: 'EIO', 6: 'ENXIO', 7: 'E2BIG',
       8: 'ENOEXEC', 9: 'EBADF', 10: 'ECHILD', 11: 'EAGAIN', 12: 'ENOMEM', 13: 'EACCES', 14: 'EFAULT',
       16: 'EBUSY', 17: 'EEXIST', 18: 'EXDEV', 19: 'ENODEV', 20: 'ENOTDIR', 21: 'EISDIR', 22: 'EINVAL',
       24: 'EMFILE', 25: 'ENOTTY', 27: 'EFBIG', 28: 'ENOSPC', 29: 'ESPIPE', 30: 'EROFS', 31: 'EMLINK',
       32: 'EPIPE', 34: 'ERANGE', 36: 'ENAMETOOLONG', 38: 'ENOSYS', 39: 'ENOTEMPTY', 40: 'ELOOP',
       61: 'ENODATA', 75: 'EOVERFLOW', 88: 'ENOTSOCK', 92: 'ENOPROTOOPT', 93: 'EPROTONOSUPPORT',
       94: 'ESOCKTNOSUPPORT', 95: 'EOPNOTSUPP', 97: 'EAFNOSUPPORT', 98: 'EADDRINUSE', 99: 'EADDRNOTAVAIL',
       104: 'ECONNRESET', 106: 'EISCONN', 107: 'ENOTCONN', 110: 'ETIMEDOUT', 111: 'ECONNREFUSED'}
def e(v):
    return 'n/a' if v is None else ERR.get(v, str(v))

def main():
    args = [a for a in sys.argv[1:]]
    md = None
    if '--md' in args:
        i = args.index('--md'); md = args[i + 1]; del args[i:i + 2]
    rk, lx = parse(args[0]), parse(args[1])
    progs_dir = args[2] if len(args) > 2 else None
    rows, match, missing = [], 0, 0
    for name in sorted(lx):
        L, R = lx[name], rk.get(name)
        if R is None or R['end'] is None:
            missing += 1
            rows.append((name, '-', 'program', 'did not finish', L['end'] or '?'))
            continue
        before = len(rows)
        names = call_names(progs_dir, name)
        for c in sorted(set(L['calls']) | set(R['calls'])):
            a, b = R['calls'].get(c), L['calls'].get(c)
            if a != b:
                rows.append((name, str(c), names[c] if c < len(names) else '?', e(a), e(b)))
        for case in sorted(set(L['ltp']) | set(R['ltp'])):
            a, b = R['ltp'].get(case, ('n/a', '')), L['ltp'].get(case, ('n/a', ''))
            if a[0] != b[0]:
                rows.append((name, case, 'LTP', ' '.join(a).strip(), ' '.join(b).strip()))
        if R['end'] != L['end']:
            rows.append((name, '-', 'exit', R['end'], L['end']))
        if R['fs'] != L['fs']:
            ra, la = set(R['fs']), set(L['fs'])
            rows.append((name, '-', 'fs', '; '.join(sorted(ra - la))[:120] or '=',
                         '; '.join(sorted(la - ra))[:120] or '='))
        if len(rows) == before:
            match += 1
    extra = sorted(set(rk) - set(lx))
    # Per-syscall success on each kernel over the same programs: low on both
    # means the generator builds bad args; low only on rk means rk rejects
    # valid ones.
    cov = {}
    for name in lx:
        names = call_names(progs_dir, name)
        for side, P in (('rk', rk.get(name)), ('lx', lx[name])):
            if not P:
                continue
            for c, err in P['calls'].items():
                if c < len(names):
                    base = names[c].split('$')[0]
                    t = cov.setdefault(base, {'rk': [0, 0], 'lx': [0, 0]})[side]
                    t[0] += err == 0
                    t[1] += 1
    cov_out = ['', '| syscall | rk ok/n | Linux ok/n |', '|---|---|---|']
    for k in sorted(cov):
        r, l = cov[k]['rk'], cov[k]['lx']
        cov_out.append('| %s | %d/%d | %d/%d |' % (k, r[0], r[1], l[0], l[1]))
    out = ['| program | call | syscall/kind | rust-kernel | Linux |', '|---|---|---|---|---|']
    out += ['| %s |' % ' | '.join(r) for r in rows]
    out.append('')
    out += cov_out
    out.append('')
    progs = len(lx)
    out.append('DIFF summary programs=%d match=%d mismatch=%d rk_missing=%d rk_only=%d'
               % (progs, match, progs - match - missing, missing, len(extra)))
    text = '\n'.join(out)
    print(text)
    if md:
        open(md, 'w').write(text + '\n')

main()
