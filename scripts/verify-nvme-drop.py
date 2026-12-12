#!/usr/bin/env python3
"""Pin NVMe teardown wiring, not hardware behavior or initialization polling.

Compare complete driver items so an extra return, shadowed acknowledgement
or unconditional free cannot pass a call-order check. Review changes against
the retirement model before updating these contracts.
"""
import argparse
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / 'crates/hal/src/nvme.rs'
CONTRACTS = (
    """impl Drop for ControllerClaim {
    fn drop(&mut self) {
        CLAIMED[usize::from(self.0 / 64)]
            .fetch_and(!(1u64 << (self.0 % 64)), Ordering::Release);
    }
}""",
    """fn release_frame(dev: &PciDevice, r: crate::dev_retire::Retire, f: PhysFrame) -> bool {
    let pinned = mm::is_dma_pinned(f.addr());
    let revoked = pinned
        && super::plan::nvme_frame_reclaim(r, false, false)
        && crate::iommu::unmap_dma(dev, &f);
    let reclaim = super::plan::nvme_frame_reclaim(r, pinned, revoked);
    if reclaim {
        mm::dealloc_frame(f);
    }
    reclaim
}""",
    """fn release_unreferenced_frame(dev: &PciDevice, f: PhysFrame) -> bool {
    if !mm::is_dma_pinned(f.addr()) || crate::iommu::unmap_dma(dev, &f) {
        mm::dealloc_frame(f);
        return true;
    }
    false
}""",
    """impl Drop for NvmeController {
    fn drop(&mut self) {
        let disabled = unsafe {
            let cc = core::ptr::read_volatile((self.bar0 + 0x14) as *const u32);
            core::ptr::write_volatile((self.bar0 + 0x14) as *mut u32, cc & !1);
            super::wait_disabled(5_000_000, || {
                core::ptr::read_volatile((self.bar0 + 0x1C) as *const u32)
            })
        };
        let r = super::plan::nvme_retire_reset(self.guard.outstanding, disabled);
        if !crate::dev_retire::may_invalidate(r) {
            core::mem::forget(self.claim.take());
            crate::kprintln!("NVMe reset timeout: retaining controller DMA frames");
            return;
        }
        let dev = self.dev;
        let mut complete = true;
        let z = || PhysFrame::placeholder();
        for f in [
            core::mem::replace(&mut self.admin.sq, z()),
            core::mem::replace(&mut self.admin.cq, z()),
            core::mem::replace(&mut self.io.sq, z()),
            core::mem::replace(&mut self.io.cq, z()),
            core::mem::replace(&mut self.dma_buf, z()),
            core::mem::replace(&mut self.prp_list, z()),
        ] {
            complete &= release_frame(&dev, r, f);
        }
        if let Some(f) = self.retired_probe.take() {
            complete &= release_frame(&dev, r, f);
        }
        for f in self.bulk.drain(..) {
            complete &= release_frame(&dev, r, f);
        }
        if !complete {
            core::mem::forget(self.claim.take());
            crate::kprintln!("NVMe incomplete DMA revocation: quarantining controller");
        }
    }
}""",
)

# Narrow lexer for nvme.rs. Keep strings opaque, including diagnostic braces.
TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\w+|\S', re.S)


def tokens(text):
    return [t for t in TOKEN.findall(text) if not t.startswith(('//', '/*'))]


def driver_items(source):
    spans = [m for m in TOKEN.finditer(source) if not m.group().startswith(('//', '/*'))]
    stream = [m.group() for m in spans]
    starts = [i for i, t in enumerate(stream)
              if t == 'mod' and stream[i:i+3] == ['mod', 'driver', '{']]
    if len(starts) != 1:
        raise ValueError('expected one NVMe driver module')
    start = starts[0] + 3
    depth = 0
    for i in range(start, len(stream)):
        t = stream[i]
        depth += (t == '{') - (t == '}')
        if depth < 0:
            return
        if depth == 0 and t in (';', '}'):
            yield stream[start:i+1], spans[start].start(), spans[i].end()
            start = i + 1
    raise ValueError('unterminated NVMe driver')


def check(source):
    items = [item for item, _, _ in driver_items(source)]
    for contract in CONTRACTS:
        expected = tokens(contract)
        prefix = expected[:4 if expected[0] == 'impl' else 2]
        if [item for item in items if item[:len(prefix)] == prefix] != [expected]:
            raise ValueError(f"expected exact production {' '.join(prefix)} in {SOURCE.name}")


def mutations():
    yield '.fetch_and(', '.fetch_or('
    yield 'cc & !1', 'cc | 1'
    yield 'self.bar0 + 0x1C', 'self.bar0 + 0x14'
    yield 'self.guard.outstanding, disabled', 'self.guard.outstanding, true'
    yield 'if !crate::dev_retire::may_invalidate(r)', 'if false'
    yield 'nvme_frame_reclaim(r, false, false)', 'nvme_frame_reclaim(r, true, true)'
    yield '&& crate::iommu::unmap_dma(dev, &f)', '&& true'
    yield 'nvme_frame_reclaim(r, pinned, revoked)', 'nvme_frame_reclaim(r, pinned, true)'
    yield 'if reclaim {', 'if true {'
    yield '|| crate::iommu::unmap_dma(dev, &f)', '|| true'
    yield 'self.retired_probe.take()', 'None'
    yield 'self.bulk.drain(..)', 'self.bulk.drain(..0)'
    for field in ('admin.sq', 'admin.cq', 'io.sq', 'io.cq', 'dma_buf', 'prp_list'):
        yield f'core::mem::replace(&mut self.{field}, z()),', ''
    yield 'complete &= release_frame', 'complete = release_frame'
    yield 'if !complete {', 'if complete {'
    yield 'core::mem::forget(self.claim.take());', 'drop(self.claim.take());'


def selftest(source):
    contracts = [tokens(c) for c in CONTRACTS]
    ranges = [(a, b) for item, a, b in driver_items(source) if item in contracts]
    count = 0
    for old, new in mutations():
        # Exercise each repeated site independently (both quarantine paths,
        # and all three revocation loops/branches). Ignore unrelated init code.
        pattern = re.compile(re.escape(old))
        matches = [m for a, b in ranges for m in pattern.finditer(source, a, b)]
        if not matches:
            raise ValueError(f'stale mutation: {old}')
        for match in matches:
            mutant = source[:match.start()] + new + source[match.end():]
            try:
                check(mutant)
            except ValueError:
                count += 1
            else:
                raise ValueError(f'mutation survived at {match.start()}: {old} -> {new}')
    print(f'NVMe Drop: rejected {count} mutations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args()
    try:
        source = SOURCE.read_text()
        check(source)
        if args.selftest:
            selftest(source)
    except ValueError as error:
        raise SystemExit(f'NVMe Drop: {error}')
    print('NVMe Drop and frame release contracts OK')
