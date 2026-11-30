//! Minimal x86_64 UEFI ABI definitions for querying the memory map,
//! locating the ACPI RSDP, and calling `ExitBootServices`.

use core::ffi::c_void;
use hal::{BootInfo, PAGE_SIZE};

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;

const EFI_SUCCESS: EfiStatus = 0;
const EFI_CONVENTIONAL_MEMORY: u32 = 7;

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
    runtime_services: *mut c_void,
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
    _alloc_pages: [usize; 2],   // AllocatePages, FreePages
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

    let mut info = BootInfo::empty();

    // Locate ACPI RSDP (prefer ACPI 2.0, fallback to 1.0).
    if !st.configuration_table.is_null() && st.number_of_table_entries > 0 {
        let mut rsdp_v1 = None;
        for i in 0..st.number_of_table_entries {
            // SAFETY: configuration_table has `number_of_table_entries` valid entries.
            let entry = unsafe { &*st.configuration_table.add(i) };
            if entry.vendor_guid == ACPI_20_TABLE_GUID {
                info.rsdp_addr = Some(entry.vendor_table as u64);
                break;
            } else if entry.vendor_guid == ACPI_10_TABLE_GUID {
                rsdp_v1 = Some(entry.vendor_table as u64);
            }
        }
        if info.rsdp_addr.is_none() {
            info.rsdp_addr = rsdp_v1;
        }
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
        if desc_size < core::mem::size_of::<EfiMemoryDescriptor>() {
            return Err("invalid UEFI memory descriptor size");
        }

        // SAFETY: Calling UEFI BootServices::ExitBootServices with the fresh map_key.
        let exit_status = unsafe { (bs.exit_boot_services)(image_handle, map_key) };
        if exit_status == EFI_SUCCESS {
            let count = map_size / desc_size;
            for i in 0..count {
                // SAFETY: `i * desc_size + size_of::<EfiMemoryDescriptor>() <= map_size`.
                let desc = unsafe {
                    core::ptr::read_unaligned(
                        buf_ptr.add(i * desc_size) as *const EfiMemoryDescriptor
                    )
                };
                if desc.ty == EFI_CONVENTIONAL_MEMORY && desc.number_of_pages > 0 {
                    let len = desc.number_of_pages.saturating_mul(PAGE_SIZE);
                    info.push_usable_region(desc.physical_start, len);
                }
            }
            return Ok(info);
        }
    }

    Err("ExitBootServices failed after retries")
}
