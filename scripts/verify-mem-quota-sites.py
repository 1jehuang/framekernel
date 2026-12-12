#!/usr/bin/env python3
"""Pin RkMemMax from GetVariable to the launch domain's frame ceiling.

Only EFI_NOT_FOUND permits an unconfigured launch. This source drift check
is not a proof of firmware authenticity, Rust resolution, runtime control
flow, subsequent quota writes or actual allocation-time enforcement.
"""
import argparse
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'crates'
UEFI = 'boot-uefi/src/uefi.rs'
BOOT = 'boot-uefi/src/boot.rs'
HAL = 'hal/src/boot.rs'
KERNEL = 'kernel/src/lib.rs'
ABI = 'kernel/src/linux_abi.rs'
MM = 'hal/src/mm.rs'
LEDGER = 'kernel/src/tenant_ledger.rs'

# Contiguous token sequences in source order. Keep identifiers and byte
# literals, discard diagnostics so strings cannot stand in for code.
SITES = {
    UEFI: [
        """
        const EFI_SUCCESS: EfiStatus = 0;
        """,
        """
        const RK_VENDOR_GUID: EfiGuid = EfiGuid {
            data1: 0x5a1d_0c3e,
            data2: 0x7b2f,
            data3: 0x4e8a,
            data4: [0x9c, 0x61, 0x2f, 0x4b, 0x8d, 0x0e, 0x7a, 0x13],
        };
        """,
        """
        const RK_MEM_MAX_NAME: [u16; 9] = [
            b'R' as u16,
            b'k' as u16,
            b'M' as u16,
            b'e' as u16,
            b'm' as u16,
            b'M' as u16,
            b'a' as u16,
            b'x' as u16,
            0,
        ];
        """,
        """
        unsafe fn load_mem_quota(st: &EfiSystemTable) -> hal::boot::MemQuotaSource {
            if st.runtime_services.is_null() {
                return hal::boot::MemQuotaSource::Rejected("RkMemMax runtime services unavailable");
            }
            let rt = unsafe { &*st.runtime_services };
            let mut buf = [0u8; 16];
            let mut size = buf.len();
            let mut attrs = 0u32;
            let status = unsafe {
                (rt.get_variable)(
                    RK_MEM_MAX_NAME.as_ptr(),
                    &RK_VENDOR_GUID,
                    &mut attrs,
                    &mut size,
                    buf.as_mut_ptr(),
                )
            };
            const EFI_BUFFER_TOO_SMALL: EfiStatus = (1 << 63) | 5;
            const EFI_NOT_FOUND: EfiStatus = (1 << 63) | 14;
            if status == EFI_BUFFER_TOO_SMALL {
                hal::boot::MemQuotaSource::Rejected("RkMemMax is not 8 bytes")
            } else if status == EFI_NOT_FOUND {
                hal::boot::MemQuotaSource::None
            } else if status != EFI_SUCCESS {
                hal::boot::MemQuotaSource::Rejected("RkMemMax read failed")
            } else {
                hal::boot::parse_mem_quota(attrs, &buf[..size.min(buf.len())])
            }
        }
        """,
        """
        pub unsafe fn exit_boot_services_and_collect_info(
            image_handle: EfiHandle,
            system_table: *mut c_void,
        ) -> Result<BootInfo, &'static str> {
            if system_table.is_null() {
                return Err("null EFI_SYSTEM_TABLE");
            }
            let st = unsafe { &*(system_table as *const EfiSystemTable) };
        """,
        """
        let mut info = BootInfo::empty();
        info.host_key = match unsafe { load_host_key(st) } {
            HostKey::Absent => hal::boot::HostKeySource::PerBoot,
            HostKey::Loaded => hal::boot::HostKeySource::Firmware,
            HostKey::Rejected(why) => hal::boot::HostKeySource::Rejected(why),
        };
        info.mem_quota = unsafe { load_mem_quota(st) };
        if let hal::boot::MemQuotaSource::Rejected(why) = info.mem_quota {
            return Err(why);
        }
        if cfg!(feature = "require-mem-quota") && matches!(info.mem_quota, hal::boot::MemQuotaSource::None) {
            return Err("RkMemMax required");
        }
        """,
        """
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status == EFI_SUCCESS {
        """,
        """
                    info.push_usable_region(start, len);
                }
            }
            return Ok(info);
        }
        """,
    ],
    BOOT: [
        """
        let boot_info =
            match unsafe { uefi::exit_boot_services_and_collect_info(image_handle, system_table) } {
                Ok(info) => info,
                Err(msg) => {
                    kprintln!("[rust-kernel] UEFI handoff failed: {msg}");
                    hal::exit_qemu(0x11)
                }
            };
        hal::boottime::mark(hal::boottime::Phase::ExitBootServices);
        """,
        """
        let boot_info = park_boot_info(boot_info);
            hal::kstack::run_on_boot_stack(kmain_on_boot_stack, boot_info as *const _ as usize)
        }

        fn park_boot_info(info: hal::boot::BootInfo) -> &'static hal::boot::BootInfo {
            static mut SLOT: core::mem::MaybeUninit<hal::boot::BootInfo> = core::mem::MaybeUninit::uninit();
            unsafe { (*(&raw mut SLOT)).write(info) }
        }

        extern "sysv64" fn kmain_on_boot_stack(info: usize) -> ! {
            kernel::kmain(unsafe { &*(info as *const hal::boot::BootInfo) })
        }
        """,
    ],
    HAL: [
        """
        pub fn parse_mem_quota(attrs: u32, data: &[u8]) -> MemQuotaSource {
            if attrs & EFI_VARIABLE_RUNTIME_ACCESS != 0 {
                return MemQuotaSource::Rejected("RkMemMax has RUNTIME_ACCESS");
            }
            if attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS == 0 {
                return MemQuotaSource::Rejected("RkMemMax lacks BOOTSERVICE_ACCESS");
            }
            if data.len() != 8 {
                return MemQuotaSource::Rejected("RkMemMax is not 8 bytes");
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(data);
            let frames = u64::from_le_bytes(b) / PAGE_SIZE;
            if frames == 0 {
                return MemQuotaSource::Rejected("RkMemMax is below one page");
            }
            MemQuotaSource::Firmware(frames)
        }
        """,
    ],
    KERNEL: [
        """
        static LAUNCH_MEM_QUOTA: core::sync::atomic::AtomicU64 =
            core::sync::atomic::AtomicU64::new(u64::MAX);
        """,
        """
        pub fn kmain(boot_info: &BootInfo) -> ! {
        """,
        """
        let (total_frames, heap_pages) = hal::mm::init(boot_info, heap_pages);
        if let hal::boot::MemQuotaSource::Firmware(frames) = boot_info.mem_quota {
            LAUNCH_MEM_QUOTA.store(frames, core::sync::atomic::Ordering::Relaxed);
            linux_abi::set_memcg_quota_for(tenant_ledger::LAUNCH_TENANT, frames);
            kprintln!("[rust-kernel] memcg launch quota: {} frames", frames);
        }
        """,
    ],
    ABI: [
        """
        fn memcg_slot(
            a: &'static [core::sync::atomic::AtomicU64; hal::mm::CHARGE_DOMAINS],
            d: u8,
        ) -> Option<&'static core::sync::atomic::AtomicU64> {
            if d == 0 {
                return None;
            }
            a.get(d as usize)
        }
        """,
        """
        fn apply_memcg_limit(d: u8) {
            use core::sync::atomic::Ordering::Relaxed;
            if let (Some(t), Some(c)) = (
                memcg_slot(&MEMCG_TENANT_MAX, d),
                memcg_slot(&MEMCG_CEILING, d),
            ) {
                hal::mm::set_domain_limit(d, t.load(Relaxed).min(c.load(Relaxed)));
            }
        }
        """,
        """
        pub fn set_memcg_quota_for(d: u8, frames: u64) {
            use core::sync::atomic::Ordering::Relaxed;
            let (Some(c), Some(t)) = (
                memcg_slot(&MEMCG_CEILING, d),
                memcg_slot(&MEMCG_TENANT_MAX, d),
            ) else {
                return;
            };
            c.store(frames, Relaxed);
            t.store(u64::MAX, Relaxed);
            apply_memcg_limit(d);
        }
        """,
    ],
    MM: [
        """
        pub fn set_domain_limit(&mut self, d: u8, frames: u64) {
            let d = d as usize;
            if d != 0 && d < crate::charge_domain::DOMAINS {
                self.dom_limits[d] = frames;
            }
        }
        """,
        """
        pub fn set_domain_limit(d: u8, frames: u64) {
            FRAME_ALLOC.lock().set_domain_limit(d, frames);
        }
        """,
    ],
    LEDGER: ['pub const LAUNCH_TENANT: u8 = 3;'],
}

TOKEN = re.compile(r'//[^\n]*|/\*.*?\*/|/\*|"(?:\\.|[^"\\])*"|\w+|\S', re.S)


def normalize(source):
    tokens = []
    for match in TOKEN.finditer(source):
        token = match.group()
        if token.startswith('//'):
            continue
        if token.startswith('/*'):
            if token.count('/*') != 1 or not token.endswith('*/'):
                raise ValueError('nested or unclosed comment requires review')
            continue
        # Feature names are policy inputs, not diagnostic strings.
        if token.startswith('"') and tokens[-2:] != ['feature', '=']:
            token = '""'
        tokens.append(token)
    return ' ' + ' '.join(tokens) + ' '


def check(path, source):
    code = normalize(source)
    start = 0
    for site in SITES[path]:
        pattern = normalize(site)
        pos = code.find(pattern)
        if pos < start or code.count(pattern) != 1:
            raise ValueError(f'{path}: expected one ordered site: {site.strip().splitlines()[0]}')
        if path == KERNEL and site == SITES[KERNEL][-1]:
            # Stay in kmain, outside conditional blocks and closures.
            depth = 0
            for token in code[start:pos].split():
                depth += (token == '{') - (token == '}')
                if depth < 0:
                    raise ValueError('quota application escaped kmain')
            if depth:
                raise ValueError('quota application nested under a new guard')
        start = pos + len(pattern) - 1
    # Reject extra writes, shadow bindings and alternative successful exits.
    for term, expected in {
        UEFI: {'info': 8, 'mem_quota': 3, 'Ok (': 1, 'load_mem_quota': 2},
        BOOT: {'boot_info': 8},
        KERNEL: {'mem_quota': 1, 'LAUNCH_MEM_QUOTA . store': 1, 'let boot_info': 0},
        HAL: {'pub const PAGE_SIZE: u64 = 4096;': 1,
              'pub const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x2;': 1,
              'pub const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x4;': 1},
    }.get(path, {}).items():
        if code.count(normalize(term)) != expected:
            raise ValueError(f'{path}: unexpected inventory for {term}')


MUTANTS = [
    (UEFI, 'feature = "require-mem-quota"', 'feature = "unrelated"'),
    (UEFI, 'cfg!(feature = "require-mem-quota")', 'false'),
    (UEFI, 'Rejected("RkMemMax runtime services unavailable")', 'None'),
    (UEFI, 'Rejected("RkMemMax read failed")', 'None'),
    (UEFI, 'Rejected("RkMemMax is not 8 bytes")', 'None'),
    (UEFI, '0x5a1d_0c3e', '0x5a1d_0c3f'),
    (UEFI, 'RK_MEM_MAX_NAME.as_ptr()', 'RK_SNAP_KEY_NAME.as_ptr()'),
    (UEFI, 'status == EFI_NOT_FOUND', 'status != EFI_SUCCESS'),
    (UEFI, 'return Err(why);', 'return Ok(info);'),
    (UEFI, 'parse_mem_quota(attrs,', 'parse_mem_quota(2,'),
    (UEFI, 'size.min(buf.len())', '8'),
    (UEFI, 'info.mem_quota = unsafe', '// info.mem_quota = unsafe'),
    (UEFI, 'return Ok(info);', 'info = BootInfo::empty(); return Ok(info);'),
    (BOOT, 'park_boot_info(boot_info)', 'park_boot_info(hal::boot::BootInfo::empty())'),
    (HAL, 'if data.len() != 8', 'if data.len() < 8'),
    (HAL, 'u64::from_le_bytes(b) / PAGE_SIZE', 'u64::from_le_bytes(b)'),
    (KERNEL, 'LAUNCH_MEM_QUOTA.store(frames', 'LAUNCH_MEM_QUOTA.store(u64::MAX'),
    (KERNEL, 'set_memcg_quota_for(tenant_ledger::LAUNCH_TENANT, frames)',
     'set_memcg_quota_for(0, frames)'),
    (LEDGER, 'LAUNCH_TENANT: u8 = 3', 'LAUNCH_TENANT: u8 = 0'),
    (ABI, 'c.store(frames, Relaxed)', 'c.store(u64::MAX, Relaxed)'),
    (ABI, 't.load(Relaxed).min(c.load(Relaxed))', 't.load(Relaxed).max(c.load(Relaxed))'),
    (MM, 'self.dom_limits[d] = frames;', 'self.dom_limits[d] = u64::MAX;'),
]


def main(mutants):
    sources = {path: (ROOT / path).read_text() for path in SITES}
    for path, source in sources.items():
        check(path, source)
    print('RkMemMax: firmware-to-domain wiring OK')
    if mutants:
        for path, old, new in MUTANTS:
            source = sources[path]
            if source.count(old) != 1:
                raise ValueError(f'{path}: stale mutant anchor: {old}')
            try:
                check(path, source.replace(old, new))
            except ValueError:
                continue
            raise ValueError(f'{path}: survived mutation: {new}')
        print(f'RkMemMax: rejected {len(MUTANTS)} mutations')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mutants', '--selftest', action='store_true')
    try:
        main(parser.parse_args().mutants)
    except (OSError, ValueError) as error:
        parser.exit(1, f'{error}\n')
