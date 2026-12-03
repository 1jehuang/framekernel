//! CMOS real-time clock (MC146818-compatible, ports 0x70/0x71) for seeding
//! `CLOCK_REALTIME` at boot. Decoding is pure and host-tested; only the port
//! reads are `unsafe`.

/// Raw CMOS time registers: seconds, minutes, hours, day, month, year,
/// century (0 if absent), status register B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRaw {
    pub sec: u8,
    pub min: u8,
    pub hour: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    pub century: u8,
    pub status_b: u8,
}

/// UTC calendar time decoded from the RTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

fn bcd(v: u8) -> u8 {
    (v >> 4) * 10 + (v & 0x0f)
}

/// Decode BCD/binary and 12/24-hour encodings (status B bits 2 and 1).
/// Two-digit years without a century register are taken as 20xx.
pub fn decode(raw: RtcRaw) -> RtcTime {
    let binary = raw.status_b & 0x04 != 0;
    let h24 = raw.status_b & 0x02 != 0;
    let conv = |v: u8| if binary { v } else { bcd(v) };
    let pm = raw.hour & 0x80 != 0;
    let mut hour = conv(raw.hour & 0x7f);
    if !h24 {
        hour %= 12;
        if pm {
            hour += 12;
        }
    }
    let century = match conv(raw.century) {
        19..=99 => conv(raw.century) as u16,
        _ => 20,
    };
    RtcTime {
        year: century * 100 + conv(raw.year) as u16,
        month: conv(raw.month),
        day: conv(raw.day),
        hour,
        min: conv(raw.min),
        sec: conv(raw.sec),
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
fn cmos(reg: u8) -> u8 {
    use core::arch::asm;
    let v: u8;
    // SAFETY: 0x70/0x71 are the architectural CMOS index/data ports; selecting a
    // time register (bit 7 kept set so NMIs stay disabled across the access, as
    // firmware leaves them) and reading it has no memory side effects.
    unsafe {
        asm!("out dx, al", in("dx") 0x70u16, in("al") reg | 0x80, options(nomem, nostack, preserves_flags));
        asm!("in al, dx", in("dx") 0x71u16, out("al") v, options(nomem, nostack, preserves_flags));
    }
    v
}

/// Read the RTC, retrying until two consecutive reads agree outside an
/// update cycle (status A bit 7). `None` if it never settles.
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
pub fn read(century_reg: u8) -> Option<RtcTime> {
    let snap = || {
        let mut spins = 0u32;
        while cmos(0x0a) & 0x80 != 0 {
            spins += 1;
            if spins > 1_000_000 {
                return None;
            }
        }
        Some(RtcRaw {
            sec: cmos(0x00),
            min: cmos(0x02),
            hour: cmos(0x04),
            day: cmos(0x07),
            month: cmos(0x08),
            year: cmos(0x09),
            century: if century_reg != 0 {
                cmos(century_reg)
            } else {
                0
            },
            status_b: cmos(0x0b),
        })
    };
    for _ in 0..8 {
        let a = snap()?;
        if snap()? == a {
            return Some(decode(a));
        }
    }
    None
}

/// No RTC on hosted targets.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
pub fn read(_century_reg: u8) -> Option<RtcTime> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(sec: u8, min: u8, hour: u8, day: u8, month: u8, year: u8, century: u8, b: u8) -> RtcRaw {
        RtcRaw {
            sec,
            min,
            hour,
            day,
            month,
            year,
            century,
            status_b: b,
        }
    }

    #[test]
    fn decodes_bcd_24h_with_century() {
        let t = decode(raw(0x59, 0x22, 0x08, 0x03, 0x12, 0x26, 0x20, 0x02));
        assert_eq!(
            t,
            RtcTime {
                year: 2026,
                month: 12,
                day: 3,
                hour: 8,
                min: 22,
                sec: 59
            }
        );
    }

    #[test]
    fn decodes_binary_12h_pm_and_midnight() {
        // 0x80|11 = 11 PM in binary 12-hour mode -> 23:00.
        let t = decode(raw(5, 7, 0x80 | 11, 31, 1, 99, 0, 0x04));
        assert_eq!((t.year, t.hour, t.min, t.sec), (2099, 23, 7, 5));
        // 12 AM -> 00, 12 PM -> 12 (BCD, 12-hour).
        assert_eq!(decode(raw(0, 0, 0x12, 1, 1, 0, 0, 0)).hour, 0);
        assert_eq!(decode(raw(0, 0, 0x80 | 0x12, 1, 1, 0, 0, 0)).hour, 12);
    }
}
