//! Console UART discovery: ACPI SPCR and PCI class 0x0700 MMIO 16550 backends.
//!
//! AWS Nitro `.metal` hosts expose the EC2 serial console as a PCI MMIO 16550A
//! (e.g. BDF 09:00.0, BAR 0xa1f00000) rather than legacy COM1 at port 0x3f8.
//! The legacy port stays active (QEMU), and once an MMIO UART is discovered all
//! console output is mirrored to both.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

/// ACPI Generic Address Structure address space IDs.
pub const GAS_SYSTEM_MEMORY: u8 = 0;
pub const GAS_SYSTEM_IO: u8 = 1;

/// A console UART described by firmware (SPCR) or found on PCI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConsoleUart {
    /// 0 = system memory (MMIO), 1 = system I/O (port).
    pub space: u8,
    pub base: u64,
    /// Distance in bytes between consecutive 16550 registers (1 or 4).
    pub stride: u8,
    /// Access width in bytes (1 or 4).
    pub access: u8,
    /// Baud rate in bits/s, or 0 for "as configured by firmware".
    pub baud: u32,
}

impl ConsoleUart {
    /// Address of 16550 register `reg` (0..=7).
    #[inline]
    pub const fn reg_addr(&self, reg: u8) -> u64 {
        self.base + reg as u64 * self.stride as u64
    }

    /// The 8-register window is well formed: stride/access in {1, 4}, each
    /// access no wider than the stride (no straddling a neighbour register),
    /// naturally aligned, and `base + 8 * stride` does not overflow.
    pub const fn valid_window(&self) -> bool {
        (self.stride == 1 || self.stride == 4)
            && (self.access == 1 || self.access == 4)
            && self.access <= self.stride
            && self.base % self.access as u64 == 0
            && self.base != 0
            && self.base.checked_add(8 * self.stride as u64).is_some()
    }
}

const SPCR_MIN_LEN: usize = 64;

/// Parse a raw SPCR table (including its 36-byte SDT header).
///
/// Accepts 16550-compatible interface types (0x00 full 16550, 0x01 16450,
/// 0x12 16550 with GAS-described register width) and returns `None` for
/// non-16550 UARTs, a zero address, or a truncated/mis-signed table.
pub fn parse_spcr_bytes(table: &[u8]) -> Option<ConsoleUart> {
    if table.len() < SPCR_MIN_LEN || &table[0..4] != b"SPCR" {
        return None;
    }
    let len = u32::from_le_bytes([table[4], table[5], table[6], table[7]]) as usize;
    if len < SPCR_MIN_LEN || len > table.len() {
        return None;
    }
    let iface = table[36];
    let space = table[40];
    let bit_width = table[41];
    let access_size = table[43];
    let mut addr = [0u8; 8];
    addr.copy_from_slice(&table[44..52]);
    let base = u64::from_le_bytes(addr);
    if base == 0 || (space != GAS_SYSTEM_MEMORY && space != GAS_SYSTEM_IO) {
        return None;
    }
    let stride = match iface {
        0x00 | 0x01 => 1,
        // 16550-compatible with parameters from the GAS register bit width.
        0x12 => match bit_width {
            32 => 4,
            _ => 1,
        },
        _ => return None,
    };
    // A dword access on a byte-stride UART would straddle registers.
    let access = match access_size {
        3 => 4u8.min(stride),
        0 | 1 => stride.min(4),
        _ => return None,
    };
    let baud = match table[58] {
        3 => 9600,
        4 => 19200,
        6 => 57600,
        7 => 115200,
        _ => 0,
    };
    let u = ConsoleUart {
        space,
        base,
        stride,
        access,
        baud,
    };
    u.valid_window().then_some(u)
}

/// PCI serial controller (class 0x07, subclass 0x00) with a memory BAR0.
pub fn uart_from_pci(class: u8, subclass: u8, bar0_raw: u32, bar1_raw: u32) -> Option<ConsoleUart> {
    if class != 0x07 || subclass != 0x00 || bar0_raw & 1 != 0 {
        return None;
    }
    let mut base = (bar0_raw & !0xF) as u64;
    if bar0_raw & 0x6 == 0x4 {
        base |= (bar1_raw as u64) << 32;
    }
    if base == 0 {
        return None;
    }
    let u = ConsoleUart {
        space: GAS_SYSTEM_MEMORY,
        base,
        stride: 1,
        access: 1,
        baud: 0,
    };
    u.valid_window().then_some(u)
}

// Active MMIO console: base 0 = none.
static MMIO_BASE: AtomicU64 = AtomicU64::new(0);
static MMIO_STRIDE: AtomicU8 = AtomicU8::new(1);
static MMIO_ACCESS: AtomicU8 = AtomicU8::new(1);

/// Currently active MMIO console, if any.
pub fn active_mmio() -> Option<ConsoleUart> {
    let base = MMIO_BASE.load(Ordering::Acquire);
    (base != 0).then(|| ConsoleUart {
        space: GAS_SYSTEM_MEMORY,
        base,
        stride: MMIO_STRIDE.load(Ordering::Relaxed),
        access: MMIO_ACCESS.load(Ordering::Relaxed),
        baud: 0,
    })
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
mod hw {
    use super::*;

    #[inline]
    unsafe fn mmio_write(u: &ConsoleUart, reg: u8, val: u8) {
        let addr = u.reg_addr(reg);
        // SAFETY: Caller guarantees `u` describes a firmware/PCI-reported 16550
        // register window mapped UC in the identity map (3..4 GiB hole is UC on
        // the BIOS path; UEFI maps MMIO uncached).
        unsafe {
            if u.access == 4 {
                core::ptr::write_volatile(crate::phys::ptr::<u32>(addr), val as u32);
            } else {
                core::ptr::write_volatile(crate::phys::ptr::<u8>(addr), val);
            }
        }
    }

    #[inline]
    unsafe fn mmio_read(u: &ConsoleUart, reg: u8) -> u8 {
        let addr = u.reg_addr(reg);
        // SAFETY: As for `mmio_write`.
        unsafe {
            if u.access == 4 {
                core::ptr::read_volatile(crate::phys::ptr::<u32>(addr) as *const u32) as u8
            } else {
                core::ptr::read_volatile(crate::phys::ptr::<u8>(addr) as *const u8)
            }
        }
    }

    /// Program 8N1 + FIFOs, keeping the firmware divisor unless a baud is given
    /// (assumes the standard 1.8432 MHz reference clock).
    pub fn init_mmio(u: &ConsoleUart) {
        // SAFETY: `u` is a 16550 MMIO window from SPCR/PCI (see `mmio_write`).
        unsafe {
            mmio_write(u, 1, 0x00);
            if u.baud != 0 {
                let div = (115_200 / u.baud).max(1) as u16;
                mmio_write(u, 3, 0x80);
                mmio_write(u, 0, div as u8);
                mmio_write(u, 1, (div >> 8) as u8);
            }
            mmio_write(u, 3, 0x03);
            mmio_write(u, 2, 0xC7);
            mmio_write(u, 4, 0x03);
        }
        MMIO_STRIDE.store(u.stride, Ordering::Relaxed);
        MMIO_ACCESS.store(u.access, Ordering::Relaxed);
        MMIO_BASE.store(u.base, Ordering::Release);
    }

    pub fn write_byte(byte: u8) {
        let Some(u) = active_mmio() else { return };
        // SAFETY: `u` was installed by `init_mmio` from a discovered 16550.
        unsafe {
            // Bounded THRE poll: never wedge the console on a dead UART.
            let mut spins = 0u32;
            while mmio_read(&u, 5) & 0x20 == 0 && spins < 100_000 {
                core::hint::spin_loop();
                spins += 1;
            }
            mmio_write(&u, 0, byte);
        }
    }

    #[repr(C, packed)]
    #[derive(Clone, Copy)]
    struct Sdt {
        sig: [u8; 4],
        len: u32,
        _rest: [u8; 28],
    }

    fn find_spcr(rsdp: u64) -> Option<u64> {
        // SAFETY: `rsdp` is the firmware RSDP (identity mapped); revision at +15,
        // RSDT at +16, XSDT at +24 (rev >= 2).
        let (root, wide) = unsafe {
            if core::ptr::read_unaligned(crate::phys::ptr::<[u8; 8]>(rsdp) as *const [u8; 8])
                != *b"RSD PTR "
            {
                return None;
            }
            let rev = core::ptr::read_unaligned(crate::phys::ptr::<u8>(rsdp + 15) as *const u8);
            let xsdt = core::ptr::read_unaligned(crate::phys::ptr::<u64>(rsdp + 24) as *const u64);
            if rev >= 2 && xsdt != 0 {
                (xsdt, true)
            } else {
                (
                    core::ptr::read_unaligned(crate::phys::ptr::<u32>(rsdp + 16) as *const u32)
                        as u64,
                    false,
                )
            }
        };
        if root == 0 {
            return None;
        }
        // SAFETY: `root` is the firmware RSDT/XSDT header.
        let hdr = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<Sdt>(root) as *const Sdt) };
        let esz = if wide { 8 } else { 4 };
        let n = (hdr.len as usize).saturating_sub(36) / esz;
        for i in 0..n.min(256) {
            let p = root + 36 + (i * esz) as u64;
            // SAFETY: entry `i` lies within the root table length.
            let addr = unsafe {
                if wide {
                    core::ptr::read_unaligned(crate::phys::ptr::<u64>(p) as *const u64)
                } else {
                    core::ptr::read_unaligned(crate::phys::ptr::<u32>(p) as *const u32) as u64
                }
            };
            if addr == 0 {
                continue;
            }
            // SAFETY: each root entry points to an SDT header.
            let th =
                unsafe { core::ptr::read_unaligned(crate::phys::ptr::<Sdt>(addr) as *const Sdt) };
            if th.sig == *b"SPCR" {
                return Some(addr);
            }
        }
        None
    }

    pub fn spcr_uart(rsdp: u64) -> Option<ConsoleUart> {
        let addr = find_spcr(rsdp)?;
        let mut buf = [0u8; 80];
        // SAFETY: SPCR is at least 80 bytes (rev 2) in practice; we only read
        // the fixed prefix and `parse_spcr_bytes` validates the length field.
        let hdr = unsafe { core::ptr::read_unaligned(crate::phys::ptr::<Sdt>(addr) as *const Sdt) };
        let n = (hdr.len as usize).min(buf.len());
        // SAFETY: reading `n <= table length` bytes of the firmware table.
        unsafe {
            core::ptr::copy_nonoverlapping(
                crate::phys::ptr::<u8>(addr) as *const u8,
                buf.as_mut_ptr(),
                n,
            )
        };
        parse_spcr_bytes(&buf[..n])
    }

    unsafe fn cfg_read(bus: u8, dev: u8, func: u8, off: u8) -> u32 {
        let a = 0x8000_0000u32
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | (off as u32 & 0xFC);
        let v: u32;
        // SAFETY: PCI configuration mechanism #1 (0xCF8/0xCFC), ring 0.
        unsafe {
            core::arch::asm!("out dx, eax", in("dx") 0xCF8u16, in("eax") a, options(nomem, nostack, preserves_flags));
            core::arch::asm!("in eax, dx", in("dx") 0xCFCu16, out("eax") v, options(nomem, nostack, preserves_flags));
        }
        v
    }

    /// Scan buses 0..=15 (bounded for boot time) (function 0..7) for a PCI 16550 with a memory BAR.
    pub fn pci_uart() -> Option<ConsoleUart> {
        for bus in 0..16u8 {
            for dev in 0..32u8 {
                // SAFETY: config reads of vendor/header/class/BAR on present functions.
                unsafe {
                    if cfg_read(bus, dev, 0, 0) & 0xFFFF == 0xFFFF {
                        continue;
                    }
                    let multi = (cfg_read(bus, dev, 0, 0x0C) >> 16) & 0x80 != 0;
                    for func in 0..if multi { 8 } else { 1 } {
                        if cfg_read(bus, dev, func, 0) & 0xFFFF == 0xFFFF {
                            continue;
                        }
                        let class = cfg_read(bus, dev, func, 0x08);
                        let (c, s) = ((class >> 24) as u8, (class >> 16) as u8);
                        if c != 0x07 || s != 0 {
                            continue;
                        }
                        let b0 = cfg_read(bus, dev, func, 0x10);
                        let b1 = cfg_read(bus, dev, func, 0x14);
                        if let Some(u) = uart_from_pci(c, s, b0, b1) {
                            // Ensure memory decode is on (command bit 1).
                            let cmd = cfg_read(bus, dev, func, 0x04);
                            if cmd & 2 == 0 {
                                let a = 0x8000_0000u32
                                    | ((bus as u32) << 16)
                                    | ((dev as u32) << 11)
                                    | ((func as u32) << 8)
                                    | 0x04;
                                core::arch::asm!("out dx, eax", in("dx") 0xCF8u16, in("eax") a, options(nomem, nostack, preserves_flags));
                                core::arch::asm!("out dx, eax", in("dx") 0xCFCu16, in("eax") cmd | 2, options(nomem, nostack, preserves_flags));
                            }
                            return Some(u);
                        }
                    }
                }
            }
        }
        None
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub(crate) fn mirror_byte(byte: u8) {
    hw::write_byte(byte);
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub(crate) fn mirror_byte(_byte: u8) {}

/// Discover an MMIO console UART (SPCR first, then PCI class 0x0700) and
/// mirror all subsequent console output to it. Legacy COM1 stays active.
/// Returns the UART that was installed, if any. I/O-space SPCR entries are
/// ignored (legacy COM1 already covers 0x3f8).
pub fn probe_console(rsdp: Option<u64>) -> Option<ConsoleUart> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let spcr = rsdp.and_then(hw::spcr_uart);
        let u = match spcr {
            Some(u) if u.space == GAS_SYSTEM_MEMORY => Some(u),
            Some(_) => None,
            None => hw::pci_uart(),
        }?;
        // Only trust MMIO windows in the identity-mapped UC 3..4 GiB hole or above.
        if u.base < 0x8000_0000 {
            return None;
        }
        if active_mmio().is_some_and(|a| a.base == u.base) {
            // Already installed from the cmdline early console; keep its setup.
            return Some(u);
        }
        hw::init_mmio(&u);
        Some(u)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = rsdp;
        None
    }
}

/// Parse an explicit early console from a kernel command line:
/// `rk.uart=mmio,0xADDR` (8-bit registers, stride 1) or
/// `rk.uart=mmio32,0xADDR` (32-bit registers, stride 4). Only addresses at or
/// above 2 GiB (the PCI MMIO window) are accepted.
pub fn parse_uart_cmdline(cmdline: &[u8]) -> Option<ConsoleUart> {
    let arg = cmdline
        .split(|&b| b == b' ' || b == b'\t' || b == 0)
        .find_map(|w| w.strip_prefix(b"rk.uart="))?;
    let comma = arg.iter().position(|&b| b == b',')?;
    let (kind, addr) = (&arg[..comma], &arg[comma + 1..]);
    let (stride, access) = match kind {
        b"mmio" => (1, 1),
        b"mmio32" => (4, 4),
        _ => return None,
    };
    let hex = addr
        .strip_prefix(b"0x")
        .or_else(|| addr.strip_prefix(b"0X"))
        .unwrap_or(addr);
    if hex.is_empty() || hex.len() > 16 {
        return None;
    }
    let mut base = 0u64;
    for &c in hex {
        base = base << 4 | (c as char).to_digit(16)? as u64;
    }
    if base < 0x8000_0000 || base % stride as u64 != 0 {
        return None;
    }
    let u = ConsoleUart {
        space: GAS_SYSTEM_MEMORY,
        base,
        stride,
        access,
        baud: 0,
    };
    u.valid_window().then_some(u)
}

/// Install the MMIO console named by `rk.uart=` on the command line, if any.
/// Never touches MMIO unless the bootloader explicitly passed an address, so
/// QEMU (where the metal address is unmapped) is unaffected by default.
pub fn early_console_from_cmdline(cmdline: &[u8]) -> Option<ConsoleUart> {
    let u = parse_uart_cmdline(cmdline)?;
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    hw::init_mmio(&u);
    Some(u)
}

/// Write a raw boot-progress marker to the MMIO console only (no-op when none).
pub fn early_marker(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            mirror_byte(b'\r');
        }
        mirror_byte(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spcr(iface: u8, space: u8, width: u8, access: u8, addr: u64, baud: u8) -> [u8; 80] {
        let mut t = [0u8; 80];
        t[0..4].copy_from_slice(b"SPCR");
        t[4..8].copy_from_slice(&80u32.to_le_bytes());
        t[8] = 2;
        t[36] = iface;
        t[40] = space;
        t[41] = width;
        t[43] = access;
        t[44..52].copy_from_slice(&addr.to_le_bytes());
        t[58] = baud;
        t
    }

    #[test]
    fn cmdline_uart() {
        let u = parse_uart_cmdline(b"foo rk.uart=mmio,0xa1f00000 bar").unwrap();
        assert_eq!((u.base, u.stride, u.access), (0xa1f0_0000, 1, 1));
        let u = parse_uart_cmdline(b"rk.uart=mmio32,FE000000\0").unwrap();
        assert_eq!((u.base, u.stride, u.access), (0xfe00_0000, 4, 4));
        assert!(parse_uart_cmdline(b"").is_none());
        assert!(parse_uart_cmdline(b"rk.uart=io,0x3f8").is_none());
        assert!(parse_uart_cmdline(b"rk.uart=mmio,0x1000").is_none());
        assert!(parse_uart_cmdline(b"rk.uart=mmio,0xzz").is_none());
        assert!(parse_uart_cmdline(b"rk.uart=mmio,0x11111111111111111").is_none());
        assert!(parse_uart_cmdline(b"rk.uart=mmio32,0xa1f00001").is_none());
    }

    #[test]
    fn spcr_aws_metal_mmio_16550() {
        let t = spcr(0x00, 0, 8, 1, 0xa1f0_0000, 7);
        let u = parse_spcr_bytes(&t).unwrap();
        assert_eq!(
            u,
            ConsoleUart {
                space: 0,
                base: 0xa1f0_0000,
                stride: 1,
                access: 1,
                baud: 115200
            }
        );
        assert_eq!(u.reg_addr(5), 0xa1f0_0005);
    }

    #[test]
    fn spcr_gas_32bit_stride() {
        let t = spcr(0x12, 0, 32, 3, 0xfe00_0000, 0);
        let u = parse_spcr_bytes(&t).unwrap();
        assert_eq!((u.stride, u.access, u.baud), (4, 4, 0));
        assert_eq!(u.reg_addr(0), 0xfe00_0000);
        assert_eq!(u.reg_addr(5), 0xfe00_0014);
    }

    #[test]
    fn spcr_legacy_io_port() {
        let u = parse_spcr_bytes(&spcr(0, 1, 8, 1, 0x3f8, 7)).unwrap();
        assert_eq!((u.space, u.base), (GAS_SYSTEM_IO, 0x3f8));
    }

    #[test]
    fn spcr_rejects_bad_input() {
        assert!(parse_spcr_bytes(&[0u8; 10]).is_none());
        let mut t = spcr(0, 0, 8, 1, 0xa1f0_0000, 7);
        t[0] = b'X';
        assert!(parse_spcr_bytes(&t).is_none());
        let mut t = spcr(0, 0, 8, 1, 0xa1f0_0000, 7);
        t[4..8].copy_from_slice(&4096u32.to_le_bytes());
        assert!(parse_spcr_bytes(&t).is_none());
        assert!(parse_spcr_bytes(&spcr(0x03, 0, 8, 1, 0x1000, 7)).is_none()); // PL011
        assert!(parse_spcr_bytes(&spcr(0, 0, 8, 1, 0, 7)).is_none());
        assert!(parse_spcr_bytes(&spcr(0, 2, 8, 1, 0x1000, 7)).is_none());
        assert!(parse_spcr_bytes(&spcr(0, 0, 8, 2, 0x1000, 7)).is_none());
    }

    #[test]
    fn pci_uart_bars() {
        assert_eq!(
            uart_from_pci(0x07, 0x00, 0xa1f0_0000, 0).unwrap().base,
            0xa1f0_0000
        );
        assert_eq!(
            uart_from_pci(0x07, 0x00, 0x0000_0004, 0x1).unwrap().base,
            0x1_0000_0000
        );
        assert!(uart_from_pci(0x07, 0x00, 0x3f9, 0).is_none()); // I/O BAR
        assert!(uart_from_pci(0x07, 0x80, 0xa1f0_0000, 0).is_none());
        assert!(uart_from_pci(0x02, 0x00, 0xa1f0_0000, 0).is_none());
        assert!(active_mmio().is_none());
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn window_sound(u: &ConsoleUart) {
        assert!(u.valid_window());
        let mut r = 0u8;
        while r < 8 {
            let a = u.reg_addr(r);
            assert!(a >= u.base && a + u.access as u64 <= u.base + 8 * u.stride as u64);
            assert!(a % u.access as u64 == 0);
            r += 1;
        }
    }

    /// @proves_module:serial
    /// Production `parse_spcr_bytes` on an arbitrary 80-byte firmware table:
    /// never panics, and any accepted UART has a well-formed register window
    /// (every `reg_addr(0..8)` access is in-window, aligned, non-straddling,
    /// overflow-free) - the precondition of the volatile MMIO in `hw`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_spcr_window_sound() {
        let t: [u8; 80] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 80);
        if let Some(u) = parse_spcr_bytes(&t[..n]) {
            if u.space == GAS_SYSTEM_MEMORY {
                window_sound(&u);
            }
        }
    }

    /// @proves_module:serial
    /// Production `uart_from_pci` and `parse_uart_cmdline` (bounded 24-byte
    /// command line): any accepted MMIO UART has a sound register window.
    #[kani::proof]
    #[kani::unwind(26)]
    fn prove_pci_and_cmdline_window_sound() {
        if kani::any() {
            if let Some(u) = uart_from_pci(kani::any(), kani::any(), kani::any(), kani::any()) {
                window_sound(&u);
            }
        } else {
            let c: [u8; 24] = kani::any();
            if let Some(u) = parse_uart_cmdline(&c) {
                window_sound(&u);
            }
        }
    }
}
