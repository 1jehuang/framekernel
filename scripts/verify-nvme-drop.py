#!/usr/bin/env python3
"""Pin NVMe initialization and teardown wiring, not hardware behavior.

Compare driver items and the initialization sequence so an extra return, shadowed acknowledgement
or unconditional free cannot pass a call-order check. Review changes against
the retirement model before updating these contracts.
"""
import argparse
import hashlib
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / 'crates/hal/src/nvme.rs'
WRAPPER = """#[cfg(any(test, target_os = "uefi", target_os = "none"))]
fn wait_disabled(limit: u32, mut status: impl FnMut() -> u32) -> bool {
    plan::wait_disabled(&mut status, limit)
}"""
INIT_PREFIX = """fn init_with(dev: &PciDevice, want_irq: bool) -> Result<Self, &'static str> {
    if !dev.is_nvme() || dev.bar0 == 0 {
        return Err("not a valid NVMe PCIe device");
    }
    let claim = ControllerClaim::acquire(dev)?;
    crate::iommu::attach(dev)?;
    pci::enable_bus_master(dev);
    let bar0 = crate::phys::p2v(dev.bar0);
    let dstrd = unsafe {
        let cap = core::ptr::read_volatile(bar0 as *const u64);
        let dstrd = (cap >> 32) & 0xF;
        let cc = core::ptr::read_volatile((bar0 + 0x14) as *const u32);
        if (cc & 1) != 0 {
            core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc & !1);
        }
        if !super::wait_disabled(5_000_000, || {
            core::ptr::read_volatile((bar0 + 0x1C) as *const u32)
        }) {
            return Err("NVMe controller did not disable before queue setup");
        }
        dstrd
    };
    if super::nvme_doorbell_offset(1, true, dstrd).is_none() {
        return Err("NVMe CAP.DSTRD places doorbells outside admitted window");
    }
    let mut bulk = alloc::vec::Vec::new();
    bulk.try_reserve_exact(BULK_PAGES)
        .map_err(|_| "OOM reserving NVMe bounce frame handles")?;
    let [asq, acq, iosq, iocq, dma_buf, prp_list] =
        super::acquire_initial_frames(mm::alloc_frame, mm::dealloc_frame)
            .ok_or("OOM allocating NVMe controller frames")?;
    let mut me = Self {
        claim: Some(claim),
        bar0,
        dstrd,
        guard: CommandGuard::default(),
        retired_probe: None,
        admin: QueuePair::new(0, asq, acq),
        io: QueuePair::new(1, iosq, iocq),
        dma_buf,
        bulk,
        prp_list,
        dev: *dev,
        io_irq_capable: false,
    };
    for f in [
        &me.admin.sq,
        &me.admin.cq,
        &me.io.sq,
        &me.io.cq,
        &me.dma_buf,
        &me.prp_list,
    ] {
        crate::iommu::map_dma(dev, f, true)?;
    }
    while me.bulk.len() < BULK_PAGES {
        let Some(f) = mm::alloc_frame() else { break };
        if crate::iommu::map_dma(dev, &f, true).is_err() {
            if !release_unreferenced_frame(dev, f) {
                core::mem::forget(me.claim.take());
                return Err("NVMe failed bounce mapping not revoked");
            }
            break;
        }
        me.bulk.push(f);
    }
    let aqa = (((QUEUE_DEPTH - 1) as u32) << 16) | ((QUEUE_DEPTH - 1) as u32);
    let cc: u32 = 1 | (6 << 16) | (4 << 20);
    unsafe {
        core::ptr::write_volatile((bar0 + 0x24) as *mut u32, aqa);
        core::ptr::write_volatile((bar0 + 0x28) as *mut u64, me.admin.sq.addr());
        core::ptr::write_volatile((bar0 + 0x30) as *mut u64, me.admin.cq.addr());
        core::ptr::write_volatile((bar0 + 0x14) as *mut u32, cc);
        if !super::plan::wait_enabled(
            &mut || core::ptr::read_volatile((bar0 + 0x1C) as *const u32),
            5_000_000,
        ) {
            return Err("NVMe controller failed to become ready");
        }
    }"""
CONTRACTS = (
    """impl ControllerClaim {
        fn acquire(dev: &PciDevice) -> Result<Self, &'static str> {
            let (word, mask) = super::plan::claim_slot(dev.bus, dev.dev, dev.func)
                .ok_or("invalid NVMe PCI function")?;
            if !crate::nvme_claim::acquire(&CLAIMED[word], mask) {
                return Err("NVMe function owned or quarantined");
            }
            Ok(Self { word, mask })
        }
    }""",
    """impl Drop for ControllerClaim {
        fn drop(&mut self) {
            crate::nvme_claim::release(&CLAIMED[self.word], self.mask);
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


def items(source, offset=0):
    spans = [m for m in TOKEN.finditer(source) if not m.group().startswith(('//', '/*'))]
    start = depth = 0
    for i, span in enumerate(spans):
        t = span.group()
        depth += (t == '{') - (t == '}')
        if depth < 0:
            raise ValueError('unexpected closing brace')
        if depth == 0 and t in (';', '}'):
            yield ([m.group() for m in spans[start:i+1]],
                   offset + spans[start].start(), offset + span.end())
            start = i + 1
    if depth:
        raise ValueError('unterminated item')


def children(source, span):
    _, a, b = span
    opening = next(m.end() for m in TOKEN.finditer(source, a, b) if m.group() == '{')
    return list(items(source[opening:b-1], opening))


def unique(spans, signature):
    prefix = tokens(signature)
    matches = [span for span in spans if any(
        span[0][i:i+len(prefix)] == prefix for i, t in enumerate(span[0])
        if t == prefix[0] and '{' not in span[0][:i])]
    if len(matches) != 1:
        raise ValueError(f'expected one {signature}')
    return matches[0]


# Full token pins also cover the part of init after enable (MDTS trim),
# and every transient probe recovery before deallocation. Review the diff
# for claim retention and timeout handling before changing any digest.
METHODS = {
    'init_with': 'dbb444fb3f7dba0e7a8afeabb7281492de08623a6f1ccef16d7d24649cb72fea',
    'recover_probe_frame': '808af0e083628b86b390840f084b53497db63083085d332fb31baa1273fd6215',
    'stale_dma_probe': '5b4caa14e76e5a7ee458bca7c11d4505525ae76d71135f9c5b77fc9cd6258e57',
    'unmapped_dma_probe': '19e8ef9597dd48a1dbcb725c04a6905fa2691eb638f807f479b77125a85bbd0a',
}


def check_writer(pci):
    writer = unique(list(items(pci)), 'fn write_msix_pair')
    if hashlib.sha256('\0'.join(writer[0]).encode()).hexdigest() != 'e918ed54fed8423c859b1866c6e0578666900610042a7a156deeff8d218b20a0':
        raise ValueError('review shared MSI-X layout and vector masking')


def check_claim(source):
    expected = '''use super::sync::{AtomicU64, Ordering};
        #[inline]
        pub(crate) fn acquire(word: &AtomicU64, mask: u64) -> bool {
            word.fetch_or(mask, Ordering::Acquire) & mask == 0
        }
        #[inline]
        pub(crate) fn release(word: &AtomicU64, mask: u64) {
            word.fetch_and(!mask, Ordering::Release);
        }'''
    if tokens(source) != tokens(expected):
        raise ValueError('review NVMe atomic claim operations')


def check(source):
    root = list(items(source))
    wrapper = unique(root, 'fn wait_disabled')
    if wrapper[0] != tokens(WRAPPER):
        raise ValueError('expected exact wait_disabled adapter')
    driver = children(source, unique(root, 'mod driver'))
    methods = children(source, unique(driver, 'impl NvmeController'))
    init = unique(methods, 'fn init_with')
    prefix = tokens(INIT_PREFIX)
    if init[0][:len(prefix)] != prefix:
        raise ValueError('expected disable, queue programming and enable acknowledgement')
    scan = unique(root, 'fn probe_changed')
    if scan[0] != tokens('''unsafe fn probe_changed(page: *const u8) -> bool {
        (0..4096).any(|i| { unsafe { page.add(i).read_volatile() != 0 } })
    }'''):
        raise ValueError('expected full-page volatile NVMe probe observation')
    irq = unique(root, 'fn program_msix')
    if hashlib.sha256('\0'.join(irq[0]).encode()).hexdigest() != '606efae24fd1921162e82f84f9520d2d679ba9c0a4f2c93839f2aaaea0b20480':
        raise ValueError('review NVMe vector routing before function unmask')
    checked = [wrapper, scan, irq]
    for name, expected_hash in METHODS.items():
        method = unique(methods, 'fn ' + name)
        if hashlib.sha256('\0'.join(method[0]).encode()).hexdigest() != expected_hash:
            raise ValueError(f'review NVMe retirement method: {name}')
        checked.append(method)
    for contract in CONTRACTS:
        expected = tokens(contract)
        prefix = expected[:4 if expected[0] == 'impl' else 2]
        matches = [span for span in driver if span[0][:len(prefix)] == prefix]
        if len(matches) != 1 or matches[0][0] != expected:
            raise ValueError(f"expected exact production {' '.join(prefix)} in {SOURCE.name}")
        checked.extend(matches)
    return checked


def mutations():
    yield 'claim_slot(dev.bus, dev.dev, dev.func)', 'claim_slot(dev.bus, dev.dev, 0)'
    yield 'CLAIMED[word]', 'CLAIMED[0]'
    yield '!crate::nvme_claim::acquire', 'crate::nvme_claim::acquire'
    yield 'Ok(Self { word, mask })', 'Ok(Self { word, mask: 0 })'
    yield 'CLAIMED[self.word]', 'CLAIMED[0]'
    yield 'self.mask);', '!self.mask);'
    yield 'if n != count', 'if n < 2'
    yield 'write_msix_pair(count,', 'write_msix_pair(2,'
    yield '(table + off), value)', '(table + off), 0)'
    yield 'crate::pci::msix_unmask_function(dev)', 'true'
    for frame in ('f', 'stray'):
        yield f'poll_faults_for(&self.dev, {frame}.addr(), true)', 'poll_faults()'
    yield '(0..4096).any', '(0..4095).any'
    yield 'page.add(i).read_volatile()', 'page.add(i).read()'
    yield 'let touched = unsafe { super::probe_changed', 'let touched = false && unsafe { super::probe_changed'
    yield 'me.bulk.drain(keep..)', 'me.bulk.drain(keep..keep)'
    yield 'if me.claim.is_none()', 'if false'
    yield 'core::mem::forget(me.claim.take());', 'drop(me.claim.take());'
    yield 'self.retired_probe = Some(frame);', 'mm::dealloc_frame(frame);'
    yield 'let f = self.recover_probe_frame(f)?;', ''
    yield 'let stray = self.recover_probe_frame(stray)?;', ''
    yield 'self.guard.outstanding = true;', 'self.guard.outstanding = false;'
    yield 'if !crate::iommu::unmap_dma(&self.dev, &f)', 'if false'

    yield 'plan::wait_disabled(&mut status, limit)', 'true'
    yield 'plan::wait_disabled(&mut status, limit)', 'plan::wait_enabled(&mut status, limit)'
    yield 'super::wait_disabled(5_000_000', 'super::wait_disabled(0'
    yield 'if !super::wait_disabled', 'if super::wait_disabled'
    yield '(bar0 + 0x1C)', '(bar0 + 0x14)'
    yield 'let aqa =', 'return Ok(me); let aqa ='
    yield 'if !super::plan::wait_enabled', 'if super::plan::wait_enabled'
    yield 'super::plan::wait_enabled(', 'super::plan::wait_disabled('
    yield 'return Err("NVMe controller failed to become ready");', ''
    yield 'return Err("NVMe controller did not disable before queue setup");', ''
    yield 'let dstrd = unsafe {', 'unsafe { core::ptr::write_volatile((bar0 + 0x24) as *mut u32, 0); } let dstrd = unsafe {'
    yield 'nvme_claim::release(', 'nvme_claim::acquire('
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
    ranges = [(a, b) for _, a, b in check(source)]
    count = 0
    for old, new in mutations():
        # Exercise each repeated site independently (both quarantine paths,
        # and all three revocation loops/branches).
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
    print(f'NVMe init, Drop: rejected {count} mutations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args()
    try:
        pci = SOURCE.with_name('pci.rs').read_text()
        check_writer(pci)
        if args.selftest:
            for old, new in [('16 * v;', '12 * v;'), ('if v < 2 {', 'if v < 3 {'),
                             ('write(entry + 12, 1)', 'write(entry + 12, 0)'),
                             ('0..u64::from(count)', '0..2u64')]:
                if pci.count(old) != 1:
                    raise ValueError('stale MSI-X mutant: ' + old)
                try:
                    check_writer(pci.replace(old, new))
                except ValueError:
                    print('MSI-X writer rejected: ' + new)
                else:
                    raise ValueError('MSI-X mutant survived: ' + new)
        claim = SOURCE.with_name('nvme_claim.rs').read_text()
        check_claim(claim)
        if args.selftest:
            for old, new in [('Ordering::Acquire', 'Ordering::Relaxed'),
                             ('Ordering::Release', 'Ordering::Relaxed'),
                             ('fetch_and', 'fetch_or'), ('!mask', 'mask'), ('== 0', '!= 0')]:
                try:
                    check_claim(claim.replace(old, new))
                except ValueError:
                    print('NVMe claim rejected mutation of ' + old)
                else:
                    raise ValueError('claim mutant survived: ' + old)
        source = SOURCE.read_text()
        check(source)
        if args.selftest:
            selftest(source)
    except ValueError as error:
        raise SystemExit(f'NVMe init, Drop: {error}')
    print('NVMe init, Drop and frame release contracts OK')
