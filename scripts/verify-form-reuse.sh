#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
lake build RkProofs.FormDirectScrub RkProofs.FormFrameBridge RkProofs.FormScrubSpan RkProofs.InvocationReuse RkProofs.UpstreamKScrub RkProofs.UpstreamBootCacheLive >/dev/null
lake env python3 - <<'PY'
import runpy, subprocess
check = runpy.run_path("../../scripts/check-lean-audit-output.py")["check"]
from pathlib import Path

# The Rust pointer cast and the FFI call remain outside both provers.
shim = ' '.join(Path('../../crates/hal/src/form_leaf.rs').read_text().split())
for call in ('unsafe { form_frame_zero(word_index(dst as u64)) }',
             'unsafe { form_bulk_copy(word_index(dst as u64), word_index(src as u64), n as u64) }'):
    if shim.count(call) != 1:
        raise SystemExit('review Form shim word conversion: ' + call)

# Pin the arithmetic projection, not the existence or stability of mappings.
phys = ' '.join(Path('../../crates/hal/src/phys.rs').read_text().split())
for clause in ('pub const DIRECT_MAP_BASE: u64 = 0xffff_8000_0000_0000;',
               'pub const KERNEL_SCRATCH_BASE: u64 = 0xffff_ff80_0000_0000;',
               'pub fn p2v(pa: u64) -> u64 { pa.wrapping_add(offset()) }',
               'pub fn ptr<T>(pa: u64) -> *mut T { p2v(pa) as *mut T }'):
    if phys.count(clause) != 1:
        raise SystemExit('review Form direct-map projection: ' + clause)

checks = {
    'FormDirectScrub': ('FormDirectScrub', ['protected_span'],
                        'translate offset (calls j)', 'translate offset (calls j + 4096)'),
    'FormScrubSpan': ('FormScrubSpan', ['exact_span', 'realizable', 'independent'],
                      'b.regs 0 = calls j / 8', 'b.regs 0 = calls j / 8 + 1'),
    'FormEntryCS': ('RkProofs.FormEntryCS', ['low_bits', 'user_branch'],
                    'rdLE 1 m a % 4 = rdLE', 'rdLE 1 m (a + 1) % 4 = rdLE'),
    'FormFrameBridge': ('RkProofs.FormFrameBridge', ['same_bytes'],
                        '256 ^ (x % 8)', '256 ^ (x % 7)'),
    'UpstreamKScrub': ('UpstreamKScrub', ['scrub_frames', 'tenant_reuse'],
                       'words : s.regs 1 = count * 512', 'words : s.regs 1 = count * 511'),
    'UpstreamKGuest': ('RkProofs.UpstreamKGuest', ['invocation_bound'],
                       '(limit - used - 12) / 19', '(limit - used - 12) / 18'),
    'UpstreamBootCacheLive': ('RkProofs.UpstreamBootCacheLive', ['tenant_miss_after_loads'],
                              'wr = true → privateByte t p', 'wr = false → privateByte t p'),
    'InvocationReuse': ('RkProofs.InvocationReuse', ['independent', 'exterior', 'bounded_reuse'],
                        'j < base + used', 'j ≤ base + used'),
}
for mod, (ns, names, old, new) in checks.items():
    src = Path(f'RkProofs/{mod}.lean').read_text()
    audit = ''.join(f'\n#print axioms {ns}.{name}' for name in names)
    def run(text):
        return subprocess.run(['lean', '-DwarningAsError=true', '--stdin'], input=text,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    good = run(src + audit + '\n')
    if good.returncode or src.count(old) != 1:
        raise SystemExit(f'{mod}: bad baseline or mutation anchor\n{good.stdout}')
    check(audit, good.stdout)
    bad = run(src.replace(old, new))
    if not bad.returncode or 'error:' not in bad.stdout:
        raise SystemExit(f'{mod}: no proof failure\n{bad.stdout}')
    print(f'{mod}: audited {len(names)} theorems, rejected {new}')
PY
