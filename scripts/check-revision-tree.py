"""Verify raw regular files and executable bits before running a local build.

Arguments: Git tree ID and fresh extraction directory. Run from the source
repository. Assumes trusted verifier, Git and filesystem; not a sandbox.
"""
import hashlib, os, stat, subprocess, sys

tree, root = sys.argv[1:]
os.environ['GIT_NO_REPLACE_OBJECTS'] = '1'
entries = subprocess.check_output(['git', 'ls-tree', '-rz', tree]).split(b'\0')
expected = {}
for entry in entries[:-1]:
    meta, name = entry.split(b'\t', 1)
    mode, kind, oid = meta.split()
    if kind != b'blob' or mode not in (b'100644', b'100755'):
        sys.exit(f'unsupported release input: {name!r}')
    expected[name] = (mode, oid)

def fail(error):
    raise error

if not os.path.isdir(root) or os.path.islink(root):
    sys.exit('expected a real extraction directory')
base = os.fsencode(root)
for directory, dirs, files in os.walk(base, onerror=fail):
    for child in dirs:
        if os.path.islink(os.path.join(directory, child)):
            sys.exit(f'unexpected directory link: {child!r}')
    for child in files:
        path = os.path.join(directory, child)
        name = os.path.relpath(path, base)
        mode = os.lstat(path).st_mode
        if not stat.S_ISREG(mode) or name not in expected:
            sys.exit(f'unexpected release input: {name!r}')
        want, oid = expected.pop(name)
        with open(path, 'rb') as f:
            data = f.read()
        h = hashlib.new({40: 'sha1', 64: 'sha256'}[len(oid)])
        h.update(b'blob %d\0' % len(data))
        h.update(data)
        if h.hexdigest().encode() != oid or bool(mode & stat.S_IXUSR) != (want == b'100755'):
            sys.exit(f'changed release input: {name!r}')
if expected:
    sys.exit(f'missing release input: {next(iter(expected))!r}')
