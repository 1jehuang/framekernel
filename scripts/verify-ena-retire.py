#!/usr/bin/env python3
"""Check production ENA retirement wiring, not physical device behavior.

Match entire small bodies so dead branches, extra releases and shadowed
acknowledgements cannot satisfy an ordered list of calls. --selftest mutates
only in memory. Review these contracts when changing driver control flow.
"""
import argparse
from hashlib import sha256
from pathlib import Path
import re

ENA = Path(__file__).resolve().parents[1] / 'crates/hal/src/ena.rs'
BARE = '#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]'
RINGS = ('aq', 'acq', 'aenq', 'tx_sq', 'tx_cq', 'rx_sq', 'rx_cq', 'mmio_resp')
AUX = ('host', 'rss_get', 'rss_set', 'probe')

CONTRACTS = {
    'stage_queues': '''
fn stage_queues<T, E, const N: usize>(
    empty: impl Fn() -> T,
    mut alloc: impl FnMut() -> Result<T, E>,
    mut revoke: impl FnMut(T),
) -> Result<([T; N], [T; N], [T; 8]), E> {
    let mut tx = core::array::from_fn(|_| empty());
    let mut rx = core::array::from_fn(|_| empty());
    let mut rings = core::array::from_fn(|_| empty());
    let mut filled = 0;
    let mut failure = None;
    for slot in tx.iter_mut().chain(&mut rx).chain(&mut rings) {
        match alloc() {
            Ok(frame) => {
                *slot = frame;
                filled += 1;
            }
            Err(err) => {
                failure = Some(err);
                break;
            }
        }
    }
    if let Some(err) = failure {
        for frame in tx.into_iter().chain(rx).chain(rings).take(filled) {
            revoke(frame);
        }
        return Err(err);
    }
    Ok((tx, rx, rings))
}
    ''',
    'queue allocation callbacks': '''
        let (tx_bufs, rx_bufs, [mmio_resp, aq, acq, aenq, tx_sq, tx_cq, rx_sq, rx_cq]) =
            stage_queues(
                PhysFrame::placeholder,
                || Self::alloc(&info.pci),
                |frame| Self::release_frame(&info.pci, frame),
            )?;
    ''',
    'AuxPages::begin_probe': '''
        fn begin_probe(&mut self, alloc: impl FnOnce() -> Option<T>) -> Result<&T, &'static str> {
            if self.probe.is_some() {
                return Err("ENA stale probe: previous frame retained until reset");
            }
            Ok(self.probe.insert(alloc().ok_or("OOM allocating ENA stale probe frame")?))
        }
    ''',
    'doorbell validation before RX publication': '''nic.rx_db = parse_create_sq_resp(&c).1;
        nic.rx_cq_head_db = rx_cq_db;
        // Device-provided doorbell offsets are untrusted: admit them before any MMIO.
        for db in [nic.tx_db, nic.rx_db] {
            if !doorbell_offset_admitted(db as usize) {
                return Err("ENA SQ doorbell offset outside admitted window");
            }
        }
        for db in [
            &mut nic.tx_cq_head_db,
            &mut nic.rx_cq_head_db,
            &mut nic.tx_cq_unmask,
            &mut nic.rx_cq_unmask,
        ] {
            if *db != 0 && !doorbell_offset_admitted(*db as usize) {
                *db = 0; // optional register: ignore rather than write out of window
            }
        }

        if !slots::separate_doorbells([
            nic.tx_db,
            nic.rx_db,
            nic.tx_cq_head_db,
            nic.rx_cq_head_db,
            nic.tx_cq_unmask,
            nic.rx_cq_unmask,
        ]) {
            return Err("ENA overlapping queue doorbells");
        }

        // Post every RX buffer but one (keeps tail != head + depth).
        for _ in 0..ENA_RING_DEPTH - 1 {
            nic.post_rx(None);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        nic.wr(nic.rx_db as usize, nic.rx_tail.counter as u32);
        Ok(nic)
    }''',
    'endpoint identity': '''pub struct EnaInfo {
    pci: PciDevice,
    pub bar0: u64,
    pub version_major: u8,
    pub version_minor: u8,
    pub controller_version: u32,
    pub caps: u32,
}''',
    'endpoint reads': '''fn endpoint_present(dev: &PciDevice) -> bool {
    endpoint_with(dev, crate::pci::read_config, crate::pci::bar_base)
}

fn endpoint_with(
    dev: &PciDevice,
    mut read: impl FnMut(u8, u8, u8, u8) -> u32,
    bar: impl FnOnce(&PciDevice, u8) -> Option<u64>,
) -> bool {
    if !dev.is_aws_ena() || dev.bar0 == 0 || dev.dev >= 32 || dev.func >= 8 {
        return false;
    }
    let mut cfg = |reg| read(dev.bus, dev.dev, dev.func, reg);
    let command = cfg(4);
    slots::endpoint_matches(
        (dev.device_id as u32) << 16 | dev.vendor_id as u32,
        cfg(0),
        (dev.class as u32) << 16 | (dev.subclass as u32) << 8 | dev.prog_if as u32,
        cfg(8) >> 8,
        cfg(12) & 0x007f_0000 == 0,
        command != u32::MAX && command & 2 != 0,
        dev.bar0,
        bar(dev, 0),
    )
}

pub fn probe(dev: &PciDevice) -> Option<EnaInfo> {
    if !endpoint_present(dev) {
        return None;
    }
    let ver = mmio_read32(dev.bar0, REG_VERSION);
    let ctrl_ver = mmio_read32(dev.bar0, REG_CONTROLLER_VERSION);
    let caps = mmio_read32(dev.bar0, REG_CAPS);
    Some(EnaInfo {
        pci: *dev,
        bar0: dev.bar0,
        version_major: ((ver >> 8) & 0xff) as u8,
        version_minor: (ver & 0xff) as u8,
        controller_version: ctrl_ver,
        caps,
    })
}''',
    'pre-attach': '''fn init_admitted(info: &EnaInfo) -> Result<Self, &'static str> {
        if !endpoint_present(&info.pci) {
            return Err("ENA PCI endpoint changed since probe");
        }
        crate::iommu::attach(&info.pci)?;
        let count = crate::pci::enable_msix_masked(&info.pci)
            .filter(|&n| n >= 2)
            .ok_or("ENA requires two masked MSI-X vectors")?;
        let (table, _) = crate::pci::msix_table(&info.pci)
            .filter(|&(_, n)| n == count)
            .ok_or("ENA MSI-X table missing or changed")?;
        let dest = (crate::lapic::current_apic_id() & 0xff) as u8;
        with_interrupt_route(
            crate::iommu::msi_route(&info.pci, crate::lapic::DEVICE_IRQ_VECTOR, dest),
            |addr, data| Self::init_routed(info, addr, data, table, count),
        )
    }

    fn init_routed(
        info: &EnaInfo,
        msi_addr: u32,
        msi_data: u32,
        table: u64,
        count: u16,
    ) -> Result<Self, &'static str> {
        if !crate::pci::write_msix_pair(count, msi_addr, msi_data, |off, value| {
            // SAFETY: the table lookup checked the span; BAR mapping is a platform premise.
            unsafe { core::ptr::write_volatile(crate::phys::ptr::<u32>(table + off), value) };
        }) {
            return Err("ENA MSI-X vector programming refused");
        }
        if !crate::pci::msix_unmask_function(&info.pci) {
            return Err("ENA MSI-X function unmask refused");
        }
        MSIX_TABLE.store(u32::from(count), core::sync::atomic::Ordering::Relaxed);
        crate::pci::enable_bus_master(&info.pci);
''',
    'LLQ admission': '''let llq_tx = match mem_bar {
            Some(bar) if llq_on => nic
                .admin(|id, ph| admin_create_sq_llq(id, ph, tx_cq_idx, depth))
                .map(|c| (bar, c)),
            _ => Err("ENA LLQ unavailable"),
        };
        let tx = match llq_tx {
            Ok((bar, c)) => {
                let off = parse_create_sq_llq_offset(&c) as u64;
                nic.llq_base = slots::llq_ring_base(bar, off)
                    .ok_or("ENA LLQ descriptor ring outside aligned window")?;
                Ok(c)
            }
            Err(_) => nic.admin(|id, ph| {
                admin_create_sq(id, ph, true, tx_cq_idx, tx_sq_phys, depth)
            }),
        };''',
    'LLQ offset': '''pub fn parse_create_sq_llq_offset(c: &AdminCompletion) -> u32 {
    get_u32(&c.raw, 16)
}''',
    'LLQ store': '''fn llq_write_entry(dst: u64, entry: &[u8; LLQ_ENTRY_SIZE]) {
    for (i, w) in entry.chunks_exact(8).enumerate() {
        let v = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
        unsafe { core::ptr::write_volatile(crate::phys::ptr::<u64>(dst + 8 * i as u64), v) };
    }
    unsafe { core::arch::asm!("sfence", options(nostack, preserves_flags)) };
}''',
    'own_take': '''fn own_take(map: &mut [u64; ENA_RING_DEPTH / 64], id: u16) -> bool {
    let ok = slots::tx_accept(id, own_test(map, id as usize));
    if ok {
        let (w, b) = slots::owned_bit(id as usize);
        map[w] &= !b;
    }
    ok
}''',
    'reap_tx_batch': '''fn reap_tx_batch(
    head: &mut RingCursor,
    owned: &mut [u64; ENA_RING_DEPTH / 64],
    inflight: &mut usize,
    mut read: impl FnMut(usize) -> [u8; TX_CDESC_SIZE],
) -> bool {
    let mut remaining = ENA_RING_DEPTH;
    let mut reaped = false;
    while let Some(next) = slots::tx_poll_budget(remaining, *inflight) {
        remaining = next;
        let c = read(io_slot_offset(head.counter, TX_CDESC_SIZE));
        let Some(id) = decode_tx_cdesc(&c, head.phase()) else {
            break;
        };
        head.advance();
        reaped = true;
        if own_take(owned, id) {
            *inflight -= 1;
        } else {
            ENA_STRAY_CDESCS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    reaped
}''',
    'reap_tx': '''fn reap_tx(&mut self) {
    let cq = &self.tx_cq;
    let reaped = reap_tx_batch(
        &mut self.tx_cq_head,
        &mut self.tx_owned,
        &mut self.tx_inflight,
        |offset| Self::read_bytes(cq, offset),
    );
    if reaped && self.tx_cq_head_db != 0 {
        self.wr(self.tx_cq_head_db as usize, self.tx_cq_head.counter as u32);
    }
}''',
    'finish_probe': '''fn finish_probe<T>(
    frame: &mut Option<T>,
    owned: bool,
    inflight: usize,
    admitted: bool,
    refused: bool,
    faults: usize,
) -> Result<(T, usize), &'static str> {
    let count = stale_probe_verdict(admitted, refused, faults)?;
    let f = slots::take_drained_probe(frame, owned, inflight)
        .ok_or("ENA stale probe: TX not drained; revoked frame retained")?;
    Ok((f, count))
}''',
    'stale_dma_probe': '''pub fn stale_dma_probe(&mut self) -> Result<usize, &'static str> {
    let f = self.aux_pages.begin_probe(crate::mm::alloc_frame)?;
    let addr = f.addr();
    if crate::iommu::map_dma(&self.dev, f, false).is_err() {
        return Err("ENA stale probe: map_dma failed");
    }
    let was = self.gate(addr, STALE_PROBE_LEN as u64);
    let f = self.aux_pages.probe.as_ref().ok_or("ENA probe missing")?;
    if !crate::iommu::unmap_dma(&self.dev, f) {
        return Err("ENA stale probe: revocation incomplete (frame retained)");
    }
    let refused = !self.gate(addr, STALE_PROBE_LEN as u64);
    if !self.tx_ready() || own_test(&self.tx_owned, self.tx_tail.slot()) {
        if let Some(f) = self.aux_pages.probe.take() {
            crate::mm::dealloc_frame(f);
        }
        return Err("ENA stale probe: TX ring busy");
    }
    let _ = crate::iommu::poll_faults();
    let slot = self.tx_tail.slot();
    if self.llq_base != 0 {
        let frame = [0u8; STALE_PROBE_LEN];
        let e = encode_llq_tx_entry(&frame, addr, slot as u16, self.tx_tail.phase());
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        llq_write_entry(self.llq_base + (slot * LLQ_ENTRY_SIZE) as u64, &e);
    } else {
        let d = encode_tx_desc(
            addr,
            STALE_PROBE_LEN as u16,
            slot as u16,
            self.tx_tail.phase(),
        );
        Self::write_bytes(
            &self.tx_sq,
            io_slot_offset(self.tx_tail.counter, TX_DESC_SIZE),
            &d,
        );
    }
    own_set(&mut self.tx_owned, slot);
    self.tx_tail.advance();
    self.tx_inflight += 1;
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    self.wr(self.tx_db as usize, self.tx_tail.counter as u32);
    let mut faults = 0;
    for _ in 0..Self::SPIN_LIMIT {
        faults += crate::iommu::poll_faults_for(&self.dev, addr, false);
        self.reap_tx();
        if faults > 0 && self.tx_inflight == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    let (f, count) = finish_probe(
        &mut self.aux_pages.probe,
        own_test(&self.tx_owned, slot),
        self.tx_inflight,
        was,
        refused,
        faults,
    )?;
    crate::mm::dealloc_frame(f);
    Ok(count)
}''',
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
) -> Result<(), &'static str> {
    drive(dev, DEV_CTL_RESET | (RESET_REASON_NORMAL << 28));
    let started = poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, true, limit);
    drive(dev, 0);
    started?;
    poll_status(|| read(dev), DEV_STS_RESET_IN_PROGRESS, false, limit)
}''',
    'init reset': '''        reset_sequence(
            &mut nic,
            |dev, value| {
                dev.wr(REG_DEV_CTL, value);
                if value != 0 {
                    dev.wr(REG_MMIO_RESP_LO, dev.mmio_resp.addr() as u32);
                    dev.wr(REG_MMIO_RESP_HI, (dev.mmio_resp.addr() >> 32) as u32);
                }
            },
            |dev| dev.rd(REG_DEV_STS),
            200_000,
        )?;
        nic.wait_sts(DEV_STS_READY, true)?;''',
    'reset_device': '''fn reset_device(&mut self) -> bool {
        reset_sequence(
            self,
            |nic, value| nic.wr(REG_DEV_CTL, value),
            |nic| nic.rd(REG_DEV_STS),
            200_000,
        )
        .is_ok()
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


# Entire production bodies: the selected buffer must agree with the grant,
# address, req_id and bitmap bit; only the SQ write offset uses the tail.
# The control channels consume the sequence before publication and only
# re-enable it after checking the completion identity and register/phase.
ADAPTERS = {
    'rd': 'd3947173248088cbb7a0f08346853dfca4c04ba5bd7e370834c43499e7a51467',
    'admin': '6a133905cba2ac1a59bc0c8644a81b52f4377fb11c5e5cafecc5685316c0a6fb',
    'post_rx_buffer': 'a7785f033fa97ecaea81ebc0964e2a5f38453d5740a2187802e67ff4c32c59e7',
    'post_rx': 'f9d54f8732adc014ccadfdf8661518eb2b2f44136852406d771b770c72553e64',
    'receive': '0faacf129c8e37545d85aed27686cbc8d7b89e390c8d3147119db900e6c019d8',
}


def check(source):
    for name, expected in ADAPTERS.items():
        start = source.index('fn ' + name + '(')
        close = '\n}' if name == 'post_rx_buffer' else '\n    }'
        end = source.index(close, start) + len(close)
        if sha256(normalize(source[start:end]).encode()).hexdigest() != expected:
            raise ValueError(f'review ENA adapter: {name}')
    production = normalize(source).partition(normalize('#[cfg(test)] mod tests {'))[0]
    store = 'llq_write_entry(self.llq_base + (slot * LLQ_ENTRY_SIZE) as u64, &e);'
    if production.count(normalize(store)) != 2 or production.count('llq_base') != 7:
        raise ValueError('review ENA LLQ base use and store sites')
    if production.count(normalize('bar0: info.pci.bar0,')) != 1 or 'info . bar0' in production:
        raise ValueError('review ENA controller BAR provenance')
    for label, contract in CONTRACTS.items():
        if production.count(normalize(contract)) != 1:
            raise ValueError(f'{label}: expected one exact production contract in {ENA.name}')
    # In particular, no other method may clear the singleton or bypass run().
    for name, expected in [('INIT_ADMISSION', 2), ('init_admitted', 2), ('InitAdmission', 4),
                           ('next_cmd_id', 4), ('mmio_seq', 4)]:
        if len(re.findall(rf'\b{name}\b', production)) != expected:
            raise ValueError(f'unexpected production references to {name}')


def mutants():
    yield 'filled += 1;', 'filled += 2;'
    yield 'failure = Some(err);', 'drop(err);'
    yield '.take(filled)', '.take(usize::saturating_sub(filled, 1))'
    yield '.take(filled)', '.take(filled + 1)'
    yield 'chain(rx).chain(rings).take(filled)', 'chain(rings).chain(rx).take(filled)'
    yield 'revoke(frame);', 'drop(frame);'
    yield 'Ok((tx, rx, rings))', 'Ok((rx, tx, rings))'
    yield '|frame| Self::release_frame(&info.pci, frame)', 'drop'
    yield 'if self.probe.is_some() {', 'if false {'
    yield 'if self.probe.is_some() {', 'if self.probe.take().is_some() {'
    yield 'let count = stale_probe_verdict(admitted, refused, faults)?;', 'let count = faults;'
    yield 'slots::take_drained_probe(frame, owned, inflight)', 'slots::take_drained_probe(frame, false, 0)'
    yield 'if !slots::separate_doorbells([', 'if false && !slots::separate_doorbells(['
    yield 'nic.rx_cq_unmask,\n        ])', '0,\n        ])'
    yield 'nic.rx_cq_head_db,\n            nic.tx_cq_unmask', '0,\n            nic.tx_cq_unmask'
    yield 'for db in [nic.tx_db, nic.rx_db]', 'for db in [nic.tx_db, nic.tx_db]'
    yield 'if *db != 0 && !doorbell_offset_admitted', 'if false && !doorbell_offset_admitted'
    yield '    pci: PciDevice,', '    pub pci: PciDevice,'
    yield 'n >= 2)', 'n >= 1)'
    yield 'n == count)', 'n <= count)'
    yield 'write_msix_pair(count,', 'write_msix_pair(2,'
    yield '(table + off), value)', '(table + off), 0)'
    yield 'if !crate::pci::msix_unmask_function(&info.pci)', 'if false'
    yield 'command != u32::MAX && command & 2 != 0', 'command & 2 != 0'
    yield 'if !endpoint_present(dev) {', 'if false {'
    yield 'if !endpoint_present(&info.pci) {', 'if false {'
    yield 'bar0: info.pci.bar0,', 'bar0: info.bar0,'
    yield 'read(dev.bus, dev.dev, dev.func, reg)', 'read(dev.bus, dev.dev, 0, reg)'
    yield 'bar(dev, 0),', 'bar(dev, 2),'
    yield 'slots::llq_ring_base(bar, off)', 'Some(bar + off)'
    yield 'let off = parse_create_sq_llq_offset(&c)', 'let off = 0'
    yield 'dst + 8 * i as u64', 'dst + 7 * i as u64'
    yield 'entry.chunks_exact(8)', 'entry.chunks_exact(7)'
    yield 'nic.llq_base = slots::', 'nic.llq_base = 0; nic.llq_base = slots::'
    yield 'self.next_cmd_id = slots::after_reply(cmd_id, c.cmd_id, 0x0fff);', 'self.next_cmd_id = Some(cmd_id);'
    yield 'if c.cmd_id != cmd_id {', 'if false {'
    yield 'Err("ENA admin command timed out")', 'self.next_cmd_id = Some(1); Err("timeout")'
    yield 'slots::begin_request(&mut self.next_cmd_id, 0x0fff)', 'Some(1)'
    yield 'slots::begin_request(&mut self.mmio_seq, u16::MAX)', 'Some(1)'
    yield 'if (w0 >> 16) as usize == reg {', 'if true {'
    yield 'slots::after_reply(seq, w0 as u16, u16::MAX)', 'Some(seq)'
    yield 'let Some(addr) = grant(id)', 'let Some(addr) = grant(slot)'
    yield 'id as u16, tail.phase()', 'slot as u16, tail.phase()'
    yield 'own_set(owned, id);', 'own_set(owned, slot);'
    yield 'write(slot * RX_DESC_SIZE, &d)', 'write(id * RX_DESC_SIZE, &d)'
    yield 'let addr = buf_addr(bufs, id);', 'let addr = buf_addr(bufs, 0);'
    yield 'self.post_rx(Some(id));', 'self.post_rx(None);'
    yield 'for _ in 0..ENA_RING_DEPTH {', 'loop {'
    yield 'remaining = next;', ''
    yield 'let mut remaining = ENA_RING_DEPTH;', 'let mut remaining = usize::MAX;'
    yield 'if own_take(owned, id) {', 'if true {'
    yield 'map[w] &= !b;', 'map[w] |= b;'
    yield 'decode_tx_cdesc(&c, head.phase())', 'decode_tx_cdesc(&c, !head.phase())'
    yield '|offset| Self::read_bytes(cq, offset)', '|offset| Self::read_bytes(cq, 0)'
    yield 'poll_faults_for(&self.dev, addr, false)', 'poll_faults()'
    yield 'poll_faults_for(&self.dev, addr, false)', 'poll_faults_for(&self.dev, addr, true)'
    yield 'own_test(&self.tx_owned, slot),', 'false,'
    yield '            self.tx_inflight,', '            0,'
    yield 'started?;', ''
    yield 'dev.wr(REG_DEV_CTL, value);', 'dev.wr(REG_DEV_CTL, 0);'
    yield '|dev| dev.rd(REG_DEV_STS)', '|dev| dev.rd(REG_DEV_CTL)'
    yield 'nic.wait_sts(DEV_STS_READY, true)?;', ''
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
