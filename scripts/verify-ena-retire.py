#!/usr/bin/env python3
"""Check production ENA retirement wiring, not physical device behavior.

Match entire small bodies so dead branches, extra releases and shadowed
acknowledgements cannot satisfy an ordered list of calls. --selftest mutates
only in memory. Review these contracts when changing driver control flow.
"""
import argparse
from pathlib import Path
import re

ENA = Path(__file__).resolve().parents[1] / 'crates/hal/src/ena.rs'
BARE = '#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]'
RINGS = ('aq', 'acq', 'aenq', 'tx_sq', 'tx_cq', 'rx_sq', 'rx_cq', 'mmio_resp')
AUX = ('host', 'rss_get', 'rss_set', 'probe')

CONTRACTS = {
    'poll_status': '''impl<F: FnMut() -> u32> slots::StatusSource for F {
    fn sample(&mut self) -> u32 {
        self()
    }
}

fn poll_status(
    mut read: impl FnMut() -> u32,
    mask: u32,
    set: bool,
    limit: u32,
) -> Result<(), &'static str> {
    match slots::poll(&mut read, mask, set, limit) {
        None => Err("ENA device status unavailable"),
        Some(true) => Ok(()),
        Some(false) => Err("ENA device status timeout"),
    }
}''',
    'reset_sequence': '''fn reset_sequence<T>(
    dev: &mut T,
    mut drive: impl FnMut(&mut T, u32),
    mut read: impl FnMut(&mut T) -> u32,
    limit: u32,
) -> bool {
    drive(dev, DEV_CTL_RESET | (RESET_REASON_NORMAL << 28));
    let started = poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, true, limit);
    drive(dev, 0);
    started.is_ok() && poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, false, limit).is_ok()
}''',
    'reset_device': '''fn reset_device(&mut self) -> bool {
        reset_sequence(
            self,
            |nic, value| nic.wr(REG_DEV_CTL, value),
            |nic| nic.rd(REG_DEV_STS),
            200_000,
        )
    }''',
    'Ena::drop': BARE + '''
        impl Drop for Ena {
            fn drop(&mut self) {
                let acked = self.reset_device();
                let dev = self.dev;
                if !retire_queues(
                    acked, &mut self.aux_pages,
                    [''' + ''.join(f'&mut self.{field},' for field in RINGS) + '''],
                    &mut self.tx_bufs, &mut self.rx_bufs,
                    PhysFrame::placeholder, |f| Self::release_frame(&dev, f),
                ) {
                    crate::kprintln!("ENA reset timeout: retaining NIC DMA frames");
                }
            }
        }
    ''',
    'retire_queues': '''
        fn retire_queues<T, const N: usize>(
            acked: bool, aux: &mut AuxPages<T>, rings: [&mut T; 8],
            tx: &mut [T; N], rx: &mut [T; N], empty: impl Fn() -> T,
            mut revoke: impl FnMut(T),
        ) -> bool {
            if !aux.retire(acked, &mut revoke) { return false; }
            for slot in rings { revoke(core::mem::replace(slot, empty())); }
            for (out, input) in tx.iter_mut().zip(rx) {
                revoke(core::mem::replace(out, empty()));
                revoke(core::mem::replace(input, empty()));
            }
            true
        }
    ''',
    'AuxPages::retire': '''
        fn retire(&mut self, acked: bool, mut revoke: impl FnMut(T)) -> bool {
            if !slots::retire_reclaims(acked) { return false; }
            for page in [''' + ''.join(f'self.{field}.take(),' for field in AUX) + ''']
                .into_iter().flatten() { revoke(page); }
            true
        }
    ''',
    'Ena::release_frame': '''
        fn release_frame(dev: &PciDevice, f: PhysFrame) {
            let pinned = crate::mm::is_dma_pinned(f.addr());
            let revoked = pinned && crate::iommu::unmap_dma(dev, &f);
            if slots::frame_reusable(pinned, revoked) { crate::mm::dealloc_frame(f); }
        }
    ''',
    'sticky admission': '''
        struct InitAdmission(core::sync::atomic::AtomicBool);
        impl InitAdmission {
            const fn new() -> Self { Self(core::sync::atomic::AtomicBool::new(false)) }
            fn run<T>(&self, setup: impl FnOnce() -> Result<T, &'static str>)
                -> Result<T, &'static str> {
                use core::sync::atomic::Ordering;
                self.0.compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
                    .map_err(|_| "ENA initialization already attempted this boot")?;
                setup()
            }
        }
    ''',
    'boot singleton': 'static INIT_ADMISSION: InitAdmission = InitAdmission::new();',
    'Ena::init': '''
        pub fn init(info: &EnaInfo) -> Result<Self, &'static str> {
            INIT_ADMISSION.run(|| Self::init_admitted(info))
        }
    ''',
}

# Narrow lexer for ena.rs. Keep literals opaque so comments and diagnostic
# strings cannot stand in for missing executable statements.
TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\w+|\S', re.S)


def normalize(text):
    return ' '.join(t for t in TOKEN.findall(text) if not t.startswith(('//', '/*')))


def check(source):
    production = normalize(source).partition(normalize('#[cfg(test)] mod tests {'))[0]
    for label, contract in CONTRACTS.items():
        if production.count(normalize(contract)) != 1:
            raise ValueError(f'{label}: expected one exact production contract in {ENA.name}')
    # In particular, no other method may clear the singleton or bypass run().
    for name, expected in [('INIT_ADMISSION', 2), ('init_admitted', 2), ('InitAdmission', 4)]:
        if len(re.findall(rf'\b{name}\b', production)) != expected:
            raise ValueError(f'unexpected production references to {name}')


def mutants():
    yield 'started.is_ok() && poll_status', 'started.is_ok() || poll_status'
    yield 'None => Err("ENA device status unavailable")', 'None => Ok(())'
    yield 'Some(false) => Err("ENA device status timeout")', 'Some(false) => Ok(())'
    yield 'slots::poll(&mut read, mask, set, limit)', 'slots::poll(&mut read, mask, !set, limit)'
    yield 'drive(dev, 0);', ''
    yield '|nic| nic.rd(REG_DEV_STS)', '|nic| nic.rd(REG_DEV_CTL)'
    yield 'self.reset_device()', 'true'
    yield 'self.reset_device()', 'self.reset_device() || true'
    yield 'let acked = self.reset_device();', 'let acked = self.reset_device(); let acked = true;'
    yield 'acked,\n            &mut self.aux_pages', 'true, &mut self.aux_pages'
    for field in (*RINGS, 'tx_bufs', 'rx_bufs', 'aux_pages'):
        yield f'&mut self.{field},', f'&mut self.other_{field},'
    yield '|f| Self::release_frame(&dev, f)', '|f| crate::mm::dealloc_frame(f)'
    yield '!aux.retire(acked, &mut revoke)', 'false'
    yield 'aux.retire(acked, &mut revoke)', 'aux.retire(true, &mut revoke)'
    yield '!slots::retire_reclaims(acked)', 'false'
    for field in AUX:
        yield f'self.{field}.take(),', ''
    for slot in ('slot', 'out', 'input'):
        yield f'revoke(core::mem::replace({slot}, empty()));', ''
    yield 'pinned && crate::iommu::unmap_dma(dev, &f)', 'true'
    yield 'let revoked = pinned', 'crate::mm::dealloc_frame(f); let revoked = pinned'
    yield 'slots::frame_reusable(pinned, revoked)', 'true'
    yield 'if slots::frame_reusable(pinned, revoked) {', 'if false { // slots::frame_reusable(pinned, revoked)'
    yield 'compare_exchange(false, true', 'compare_exchange(false, false'
    yield '        setup()', '        self.0.store(false, Ordering::Relaxed); setup()'
    yield 'static INIT_ADMISSION:', 'const INIT_ADMISSION:'
    yield 'INIT_ADMISSION.run(|| Self::init_admitted(info))', 'Self::init_admitted(info)'
    yield 'self.reset_device();', 'self.reset_device(); INIT_ADMISSION.0.store(false, Ordering::Relaxed);'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selftest', action='store_true')
    args = parser.parse_args()
    source = ENA.read_text()
    check(source)
    print('ENA retirement production wiring OK')
    if args.selftest:
        for count, (old, new) in enumerate(mutants(), 1):
            if source.count(old) != 1:
                raise ValueError(f'stale or ambiguous mutation: {old!r}')
            try:
                check(source.replace(old, new))
            except ValueError:
                continue
            raise ValueError(f'surviving mutation: {old!r} -> {new!r}')
        print(f'ENA retirement selftest rejected {count} mutants')


if __name__ == '__main__':
    try:
        main()
    except ValueError as error:
        raise SystemExit(str(error)) from error
