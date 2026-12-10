#!/usr/bin/env bash
# check-frame-mints: P0.1 capability closure for PhysFrame/SharedFrame.
# Outside `hal`, frames cannot be built at all (private fields + compile_fail
# doctests in mm.rs). Inside `hal`, only `mm` can call `from_raw`/`alias`
# (private), and every other mint goes through a named constructor that is
# allowed only in the files listed here. Fails on any new mint site.
set -u
cd "$(dirname "$0")/.."
H=crates/hal/src
fail=0
allow() { # name, allowed-files regex
  local bad
  bad=$(grep -rln --include='*.rs' "$1" "$H" | grep -vE "^$H/($2)\.rs$" || true)
  if [[ -n $bad ]]; then echo "frame mint '$1' used outside allowed files: $bad"; fail=1; fi
}
allow 'PhysFrame::from_cleared_leaf\|fn from_cleared_leaf' 'mm|paging|paging_cost_proofs'
allow 'SharedFrame::from_shared_leaf\|fn from_shared_leaf' 'mm|paging'
allow 'forged_for_selftest' 'mm|paging|heap_guard_selftest'
allow 'PhysFrame::placeholder\|fn placeholder' 'mm|pagebuf|nvme|e1000|ena'
# No struct-literal construction outside mm (private fields make it a
# compile error anyway; this keeps the reason visible).
allow 'PhysFrame *{ *addr\|SharedFrame *{ *addr' 'mm'
# FA-4 / frame_spec::lemma_share: a frame is registered as shared only from
# a by-value PhysFrame owner token (no PTE maps it: map_4k consumes the token),
# so a live private mapped frame is never promoted to shared.
if ! python3 - "$H/mm.rs" <<'PY'
import re, sys
L = open(sys.argv[1]).read().split('\n')
ok = {'PhysFrame': ('fn into_shared(self)', 'fn into_shm(self)'), 'PublishedFrame': ('fn new(frame: PhysFrame)',)}
impl, fn, sites, bad = None, None, 0, []
for i, l in enumerate(L):
    m = re.match(r'impl\s+(\w+)', l)
    if m: impl = m.group(1)
    if re.search(r'\bfn\s', l): fn = l.strip()
    reg = re.search(r'SHARED_REFS\.lock\(\)\.(register\w*)\(', l)
    if reg and not l.lstrip().startswith('//'):
        sites += 1
        expected = 'register_shm' if fn and 'fn into_shm(self)' in fn else 'register'
        if reg[1] != expected: bad.append(f'mm.rs:{i+1}: expected {expected} for {fn}')
        if not fn or not any(o in fn for o in ok.get(impl, ())):
            bad.append(f'mm.rs:{i+1}: shared registration in {fn!r} (impl {impl}) without a by-value PhysFrame token')
if sites != 3: bad.append(f'mm.rs: {sites} shared-registration sites, expected 3 (into_shared, into_shm, PublishedFrame::new)')
for b in bad: print('FA-4 share-from-token:', b)
sys.exit(1 if bad else 0)
PY
then fail=1; fi
# FA-2: every allocator issue outside boot `init` returns through the
# Verus-verified scrub (`scrub_before_exposure` -> `frame_scrub::scrub_span`).
if ! python3 - "$H/mm.rs" <<'PY'
import re, sys
L = open(sys.argv[1]).read().split('\n')
bad = []
fn = None
for i, l in enumerate(L):
    m = re.match(r'\s*pub(?:\(crate\))? fn (\w+)', l)
    if m and not l.startswith('    '): fn = m.group(1)
    if re.search(r'FRAME_ALLOC\.lock\(\)\.alloc', l) and fn != 'init':
        if not any('scrub_before_exposure(issued' in x for x in L[i + 1:i + 3]):
            bad.append(f'{sys.argv[1]}:{i + 1} ({fn})')
for b in bad: print('frame issued without scrub_before_exposure:', b)
sys.exit(1 if bad else 0)
PY
then fail=1; fi
# K-e: every frame a tenant causes is charged to its memory.max
# (`alloc_frame_charged`, arithmetic Verus-verified in `frame_charge`). The
# HAL's uncharged sources are a closed, reasoned set; a new one fails here.
if ! python3 - "$H" <<'PY'
import os, re, sys
ALLOWED = {
    'e1000.rs': (2, 'NIC DMA rings and probe frame, boot-time device state'),
    'ena.rs': (2, 'NIC DMA rings and probe frame, boot-time device state'),
    'nvme.rs': (4, 'one six-frame initial acquisition, DMA bounce buffers and probes, device state'),
    'iommu.rs': (2, 'IOMMU translation tables and device table, boot-time'),
    'smp.rs': (1, 'AP boot stacks, one per CPU'),
    'syscall.rs': (1, 'per-CPU syscall stacks'),
    'trap.rs': (1, 'per-CPU IST stacks'),
    'uaccess.rs': (1, 'usercopy boot selftest, freed at once'),
    'pagebuf.rs': (1, 'tmpfs/page-cache file pages: bounded by the VFS disk-delta quota (max_bytes), shared CAS pages are not one tenant\'s'),
    'paging.rs': (5, 'boot PML4 clone, kernel/boot ActiveTables (tenant walks use TenantTables), KPTI template, 2 selftests'),
}
root = sys.argv[1]
pat = re.compile(r'\bmm::(?:alloc_frame|alloc_contiguous)\b')
bad = []
from pathlib import Path
for missing in sorted(f for f in ALLOWED if not (Path(root) / f).is_file()):
    bad.append(f'{missing}: registered source file missing')
def scan_error(exc):
    bad.append(f'{exc.filename}: could not enumerate source directory')
paths = []
for directory, dirs, files in os.walk(root, onerror=scan_error):
    for name in dirs:
        path = Path(directory) / name
        if path.is_symlink():
            bad.append(f'{path.relative_to(root)}: symlink directory not inventoried')
    paths.extend(Path(directory) / name for name in files if name.endswith('.rs'))
for path in sorted(paths):
    f = path.relative_to(root).as_posix()
    if f == 'mm.rs':
        continue
    n = sum(len(pat.findall(l)) for l in path.read_text().splitlines()
            if not l.lstrip().startswith('//'))
    want = ALLOWED.get(f, (0, ''))[0]
    if n != want:
        bad.append(f'{f}: {n} uncharged frame sites, registry says {want}')
# The tenant-caused paging sites themselves must be charged.
L = open(os.path.join(root, 'paging.rs')).read().split('\n')
for anchor in ('impl walk::TableMemory for TenantTables', 'pub fn create_user_pml4()',
               'pub(in super::super) fn new_shadow(', 'fn alloc_zero(&mut self)'):
    idx = [i for i, l in enumerate(L) if anchor in l]
    win = [l for i in idx for l in L[i:i + 12]]
    if not any('alloc_frame_charged' in x for x in win) or any('mm::alloc_frame()' in x for x in win):
        bad.append(f'paging.rs: {anchor!r} does not allocate via alloc_frame_charged')
for b in bad: print('K-e uncharged frame source not registered:', b)
sys.exit(1 if bad else 0)
PY
then fail=1; fi
(( fail )) && exit 1
echo "frame mints: OK (closed set)"
