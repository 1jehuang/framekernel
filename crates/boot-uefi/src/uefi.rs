//! Minimal x86_64 UEFI ABI definitions for querying the memory map,
//! locating the ACPI RSDP, and calling `ExitBootServices`.

use core::ffi::c_void;
use hal::BootInfo;

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;

const EFI_SUCCESS: EfiStatus = 0;
const EFI_LOADER_CODE: u32 = 1;
const EFI_ALLOCATE_ADDRESS: u32 = 2;
const EFI_VARIABLE_BOOTSERVICE_ACCESS: u32 = 0x2;
const EFI_VARIABLE_RUNTIME_ACCESS: u32 = 0x4;

/// rust-kernel vendor GUID for loader variables (`5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13`).
const RK_VENDOR_GUID: EfiGuid = EfiGuid {
    data1: 0x5a1d_0c3e,
    data2: 0x7b2f,
    data3: 0x4e8a,
    data4: [0x9c, 0x61, 0x2f, 0x4b, 0x8d, 0x0e, 0x7a, 0x13],
};

/// UCS-2 `RkSnapKey\0`.
const RK_SNAP_KEY_NAME: [u16; 10] = [
    b'R' as u16,
    b'k' as u16,
    b'S' as u16,
    b'n' as u16,
    b'a' as u16,
    b'p' as u16,
    b'K' as u16,
    b'e' as u16,
    b'y' as u16,
    0,
];

/// UCS-2 `RkMemMax\0`: control-plane tenant memory quota (8-byte LE bytes).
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

type GetVariableFn = unsafe extern "efiapi" fn(
    name: *const u16,
    guid: *const EfiGuid,
    attributes: *mut u32,
    data_size: *mut usize,
    data: *mut u8,
) -> EfiStatus;

/// Partial `EFI_RUNTIME_SERVICES` table up through `GetVariable`.
#[repr(C)]
struct EfiRuntimeServices {
    hdr: EfiTableHeader,
    _time: [usize; 4],    // GetTime, SetTime, GetWakeupTime, SetWakeupTime
    _virtual: [usize; 2], // SetVirtualAddressMap, ConvertPointer
    get_variable: GetVariableFn,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct EfiGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// ACPI 2.0+ RSDP table GUID (`8868e871-e4f1-11d3-bc22-0080c73c8881`).
const ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_e871,
    data2: 0xe4f1,
    data3: 0x11d3,
    data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
};

/// ACPI 1.0 RSDP table GUID (`eb9d2d30-2d88-11d3-9a16-0090273fc14d`).
const ACPI_10_TABLE_GUID: EfiGuid = EfiGuid {
    data1: 0xeb9d_2d30,
    data2: 0x2d88,
    data3: 0x11d3,
    data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
};

#[repr(C)]
struct EfiTableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct EfiConfigurationTable {
    vendor_guid: EfiGuid,
    vendor_table: *const c_void,
}

#[repr(C)]
struct EfiSystemTable {
    hdr: EfiTableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: EfiHandle,
    con_in: *mut c_void,
    console_out_handle: EfiHandle,
    con_out: *mut c_void,
    standard_error_handle: EfiHandle,
    std_err: *mut c_void,
    runtime_services: *const EfiRuntimeServices,
    boot_services: *const EfiBootServices,
    number_of_table_entries: usize,
    configuration_table: *const EfiConfigurationTable,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EfiMemoryDescriptor {
    ty: u32,
    _pad: u32,
    physical_start: u64,
    virtual_start: u64,
    number_of_pages: u64,
    attribute: u64,
}

type GetMemoryMapFn = unsafe extern "efiapi" fn(
    memory_map_size: *mut usize,
    memory_map: *mut u8,
    map_key: *mut usize,
    descriptor_size: *mut usize,
    descriptor_version: *mut u32,
) -> EfiStatus;

type ExitBootServicesFn =
    unsafe extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus;

/// Partial `EFI_BOOT_SERVICES` table up through `ExitBootServices`.
/// Offsets follow the UEFI 2.10 specification (x86_64: 8-byte pointers).
#[repr(C)]
struct EfiBootServices {
    hdr: EfiTableHeader,
    _task_priority: [usize; 2], // RaiseTPL, RestoreTPL
    allocate_pages: unsafe extern "efiapi" fn(u32, u32, usize, *mut u64) -> EfiStatus,
    _free_pages: usize,
    get_memory_map: GetMemoryMapFn,
    _pool_and_events: [usize; 8], // AllocatePool, FreePool, CreateEvent..CheckEvent (2 + 6)
    _protocols: [usize; 9],       // InstallProtocolInterface..InstallConfigurationTable (9)
    _image_services: [usize; 4],  // LoadImage, StartImage, Exit, UnloadImage (4)
    exit_boot_services: ExitBootServicesFn,
}

/// Static buffer for the UEFI memory map (32 KiB holds ~680 descriptors).
#[repr(align(16))]
struct MemoryMapBuf([u8; 32 * 1024]);

static mut MEMORY_MAP_BUF: MemoryMapBuf = MemoryMapBuf([0; 32 * 1024]);

/// Outcome of looking up the snapshot host key variable.
pub enum HostKey {
    Absent,
    Loaded,
    Rejected(&'static str),
}

/// Read `RkMemMax` (8-byte LE byte count, BOOTSERVICE_ACCESS only); policy
/// checks live in the pure `hal::boot::parse_mem_quota`.
unsafe fn load_mem_quota(st: &EfiSystemTable) -> hal::boot::MemQuotaSource {
    if st.runtime_services.is_null() {
        return hal::boot::MemQuotaSource::Rejected("RkMemMax runtime services unavailable");
    }
    // SAFETY: runtime services table is valid while boot services are active.
    let rt = unsafe { &*st.runtime_services };
    let mut buf = [0u8; 16];
    let mut size = buf.len();
    let mut attrs = 0u32;
    // SAFETY: valid NUL-terminated name, GUID, and out-pointers sized as passed.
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

/// Read `RkSnapKey` (32 bytes, BOOTSERVICE_ACCESS only) into `hal::boot::host_key`
/// and zeroize the firmware-facing buffer. A runtime-visible variable is rejected:
/// it would stay readable after `ExitBootServices`.
unsafe fn load_host_key(st: &EfiSystemTable) -> HostKey {
    if st.runtime_services.is_null() {
        return HostKey::Absent;
    }
    // SAFETY: runtime services table is valid while boot services are active.
    let rt = unsafe { &*st.runtime_services };
    let mut buf = [0u8; 64];
    let mut size = buf.len();
    let mut attrs = 0u32;
    // SAFETY: valid NUL-terminated name, GUID, and out-pointers sized as passed.
    let status = unsafe {
        (rt.get_variable)(
            RK_SNAP_KEY_NAME.as_ptr(),
            &RK_VENDOR_GUID,
            &mut attrs,
            &mut size,
            buf.as_mut_ptr(),
        )
    };
    const EFI_BUFFER_TOO_SMALL: EfiStatus = (1 << 63) | 5;
    let out = if status == EFI_BUFFER_TOO_SMALL {
        HostKey::Rejected("RkSnapKey is not 32 bytes")
    } else if status != EFI_SUCCESS {
        HostKey::Absent
    } else if attrs & EFI_VARIABLE_RUNTIME_ACCESS != 0 {
        HostKey::Rejected("RkSnapKey has RUNTIME_ACCESS")
    } else if attrs & EFI_VARIABLE_BOOTSERVICE_ACCESS == 0 {
        HostKey::Rejected("RkSnapKey lacks BOOTSERVICE_ACCESS")
    } else if size != 32 {
        HostKey::Rejected("RkSnapKey is not 32 bytes")
    } else {
        // Borrow the first half of the fixed-size firmware buffer. Do not
        // create another stack array containing the raw provisioning key.
        let (key, _) = buf
            .split_first_chunk::<32>()
            .expect("64-byte firmware buffer");
        let ok = hal::boot::host_key::set(key);
        if ok {
            HostKey::Loaded
        } else {
            HostKey::Rejected("host key already set")
        }
    };
    for b in buf.iter_mut() {
        // SAFETY: valid &mut u8; volatile keeps the wipe.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    out
}

/// Locate the ACPI RSDP, snapshot the UEFI memory map, and call `ExitBootServices`.
///
/// # Safety
/// Must be called exactly once from `efi_main` with the firmware-provided
/// `image_handle` and `system_table` while UEFI boot services are still active.
pub unsafe fn exit_boot_services_and_collect_info(
    image_handle: EfiHandle,
    system_table: *mut c_void,
) -> Result<BootInfo, &'static str> {
    if system_table.is_null() {
        return Err("null EFI_SYSTEM_TABLE");
    }
    // SAFETY: Firmware passes a valid, aligned EFI_SYSTEM_TABLE pointer to efi_main.
    let st = unsafe { &*(system_table as *const EfiSystemTable) };
    if st.boot_services.is_null() {
        return Err("null EFI_BOOT_SERVICES");
    }
    // SAFETY: boot_services is valid until ExitBootServices succeeds.
    let bs = unsafe { &*st.boot_services };
    // Acquire this fixed SIPI destination once, outside the map-key retry loop.
    // Loader code is excluded from the kernel's conventional-frame inventory.
    let mut trampoline = hal::smp::TRAMPOLINE_ADDR;
    // SAFETY: boot services are live and the aligned physical-address in/out
    // parameter is valid for the call. Do not use the page on failure.
    let status =
        unsafe { (bs.allocate_pages)(EFI_ALLOCATE_ADDRESS, EFI_LOADER_CODE, 1, &mut trampoline) };
    if status != 0 || trampoline != hal::smp::TRAMPOLINE_ADDR {
        return Err("cannot reserve AP trampoline page");
    }

    let mut info = BootInfo::empty();
    // SAFETY: boot services are still active.
    info.host_key = match unsafe { load_host_key(st) } {
        HostKey::Absent => hal::boot::HostKeySource::PerBoot,
        HostKey::Loaded => hal::boot::HostKeySource::Firmware,
        HostKey::Rejected(why) => hal::boot::HostKeySource::Rejected(why),
    };
    // SAFETY: boot services are still active.
    info.mem_quota = unsafe { load_mem_quota(st) };
    // Only an absent optional variable permits an unconfigured launch.
    if let hal::boot::MemQuotaSource::Rejected(why) = info.mem_quota {
        return Err(why);
    }
    if cfg!(feature = "require-mem-quota")
        && matches!(info.mem_quota, hal::boot::MemQuotaSource::None)
    {
        return Err("RkMemMax required");
    }

    // Locate ACPI RSDP (prefer ACPI 2.0, fallback to 1.0) through the
    // Verus-proved `hal::boot::{config_table_count, rsdp_scan_step,
    // rsdp_choice}`: entry count capped, null pointers ignored, first
    // non-null pointer of each kind kept. The RSDP bytes are validated later
    // (checksums) by `hal::acpi::root::rsdp_parse`.
    if !st.configuration_table.is_null() {
        let (mut v2, mut v1) = (0u64, 0u64);
        for i in 0..hal::boot::config_table_count(st.number_of_table_entries) {
            // SAFETY: configuration_table has `number_of_table_entries` valid
            // entries and `i` is below it (capped by `config_table_count`).
            let entry = unsafe { &*st.configuration_table.add(i) };
            let kind = if entry.vendor_guid == ACPI_20_TABLE_GUID {
                hal::boot::CFG_ACPI20
            } else if entry.vendor_guid == ACPI_10_TABLE_GUID {
                hal::boot::CFG_ACPI10
            } else {
                hal::boot::CFG_OTHER
            };
            (v2, v1) = hal::boot::rsdp_scan_step(v2, v1, kind, entry.vendor_table as u64);
        }
        info.rsdp_addr = hal::boot::rsdp_choice(v2, v1);
    }

    // UEFI spec allows a single retry if the map key changes between GetMemoryMap
    // and ExitBootServices.
    for _attempt in 0..4 {
        let mut map_size = core::mem::size_of::<MemoryMapBuf>();
        let mut map_key = 0usize;
        let mut desc_size = 0usize;
        let mut desc_ver = 0u32;

        // SAFETY: Single-threaded UEFI boot context; MEMORY_MAP_BUF is exclusively ours.
        let buf_ptr = unsafe { (&raw mut MEMORY_MAP_BUF.0) as *mut u8 };

        // SAFETY: Calling UEFI BootServices::GetMemoryMap with valid out-pointers.
        let status = unsafe {
            (bs.get_memory_map)(
                &mut map_size,
                buf_ptr,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            )
        };
        if status != EFI_SUCCESS {
            return Err("GetMemoryMap failed");
        }
        let buf_len = core::mem::size_of::<MemoryMapBuf>();
        let desc_min = core::mem::size_of::<EfiMemoryDescriptor>();
        let count = hal::boot::efi_map_count(map_size, buf_len, desc_size, desc_min, desc_ver)
            .ok_or("unsupported UEFI memory descriptor version or invalid map layout")?;
        let read_desc = |i| {
            let off = hal::boot::efi_desc_offset(map_size, buf_len, desc_size, desc_min, i)?;
            // SAFETY: the checked descriptor fits in our private map buffer.
            // No GetMemoryMap call overwrites it during validation or import.
            Some(unsafe {
                core::ptr::read_unaligned(buf_ptr.add(off) as *const EfiMemoryDescriptor)
            })
        };
        if !hal::boot::efi_ranges_disjoint(count, |i| {
            read_desc(i).map(|d| (d.physical_start, d.number_of_pages))
        }) {
            return Err("invalid or overlapping UEFI physical memory ranges");
        }
        // GetMemoryMap may coalesce adjacent loader allocations. Check the
        // containing descriptor, not equality with a one-page descriptor.
        // Disjointness and alignment were established above. A page offset
        // avoids wrapping an exclusive end at the top of physical memory.
        if !(0..count).filter_map(read_desc).any(|d| {
            hal::boot::efi_loader_owns_page(
                d.ty,
                d.attribute,
                d.physical_start,
                d.number_of_pages,
                trampoline,
            )
        }) {
            return Err("final UEFI map does not confirm AP trampoline reservation");
        }

        // SAFETY: Calling UEFI BootServices::ExitBootServices with the fresh map_key.
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status == EFI_SUCCESS {
            for i in 0..count {
                let desc = read_desc(i).ok_or("invalid UEFI descriptor offset")?;
                if let Some((start, len)) = hal::boot::efi_usable(
                    hal::boot::efi_conventional_nonruntime(desc.ty, desc.attribute),
                    desc.physical_start,
                    desc.number_of_pages,
                ) {
                    info.push_usable_region(start, len);
                }
            }
            return Ok(info);
        }
    }

    Err("ExitBootServices failed after retries")
}
