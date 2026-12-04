//! CMOS real-time clock (MC146818-compatible, ports 0x70/0x71) for seeding
//! `CLOCK_REALTIME` at boot. Decoding is pure and host-tested; only the port
//! reads are `unsafe`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Raw CMOS time registers: seconds, minutes, hours, day, month, year,
/// century (0 if absent), status register B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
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
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RtcTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

#[cfg(verus_keep_ghost)]
verus! {

/// Two packed BCD digits are both decimal.
pub open spec fn valid_bcd(v: u8) -> bool {
    v / 16 <= 9 && v % 16 <= 9
}

/// Intended value of a register: binary as is, else the two BCD digits.
pub open spec fn dec(binary: bool, v: u8) -> int {
    if binary { v as int } else { (v / 16) as int * 10 + (v % 16) as int }
}

/// Intended 24-hour value of the hour register (bit 7 = PM in 12-hour mode;
/// 12 AM is hour 0, 12 PM is hour 12).
pub open spec fn hour24(binary: bool, h24: bool, raw_hour: u8) -> int {
    let h = dec(binary, (raw_hour % 128) as u8);
    if h24 { h } else { h % 12 + if raw_hour >= 128 { 12int } else { 0int } }
}

} // verus!

/// Packed BCD to binary. Verus: never overflows (at most 165 for any byte)
/// and equals the two-digit decimal value.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r as int == (v / 16) as int * 10 + (v % 16) as int,
        r <= 165,
        valid_bcd(v) ==> r <= 99,
))]
fn bcd(v: u8) -> u8 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(v >> 4u8 == v / 16) by (bit_vector);
        assert(v & 0x0fu8 == v % 16) by (bit_vector);
    }
    (v >> 4) * 10 + (v & 0x0f)
}

/// One register in the encoding selected by status B bit 2.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r as int == dec(binary, v),
))]
fn conv(binary: bool, v: u8) -> u8 {
    if binary { v } else { bcd(v) }
}

/// Decode BCD/binary and 12/24-hour encodings (status B bits 2 and 1).
/// Two-digit years without a century register are taken as 20xx.
///
/// Verus (root `crates/hal/verus/rtc.rs`, every input, unbounded): total
/// (no overflow or panic on any byte the CMOS returns), every field is the
/// intended decimal value, the hour is the 24-hour reading (12 AM -> 0,
/// 12 PM -> 12), a 12-hour reading is always < 24, and the year is the
/// century register's value (19..=99) or 20 times 100 plus the year register.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.sec as int == dec(raw.status_b & 4 != 0, raw.sec),
        r.min as int == dec(raw.status_b & 4 != 0, raw.min),
        r.day as int == dec(raw.status_b & 4 != 0, raw.day),
        r.month as int == dec(raw.status_b & 4 != 0, raw.month),
        r.hour as int == hour24(raw.status_b & 4 != 0, raw.status_b & 2 != 0, raw.hour),
        raw.status_b & 2 == 0 ==> r.hour < 24,
        r.year as int == (if 19 <= dec(raw.status_b & 4 != 0, raw.century) <= 99 {
                dec(raw.status_b & 4 != 0, raw.century) } else { 20 }) * 100
            + dec(raw.status_b & 4 != 0, raw.year),
        1900 <= r.year,
))]
pub fn decode(raw: RtcRaw) -> RtcTime {
    #[cfg(verus_keep_ghost)]
    proof! {
        let h = raw.hour;
        assert(h & 0x80u8 == 0u8 <==> h < 128u8) by (bit_vector);
        assert(h & 0x7fu8 == h % 128) by (bit_vector);
    }
    let binary = raw.status_b & 0x04 != 0;
    let h24 = raw.status_b & 0x02 != 0;
    let pm = raw.hour & 0x80 != 0;
    let mut hour = conv(binary, raw.hour & 0x7f);
    if !h24 {
        hour %= 12;
        if pm {
            hour += 12;
        }
    }
    let c = conv(binary, raw.century);
    let century: u16 = if 19 <= c && c <= 99 { c as u16 } else { 20 };
    RtcTime {
        year: century * 100 + conv(binary, raw.year) as u16,
        month: conv(binary, raw.month),
        day: conv(binary, raw.day),
        hour,
        min: conv(binary, raw.min),
        sec: conv(binary, raw.sec),
    }
}

/// Whether two back-to-back snapshots agree (the read settled outside an
/// update cycle). Pure so the retry policy is checked on the host.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (a == b)))]
pub fn settled(a: RtcRaw, b: RtcRaw) -> bool {
    a.sec == b.sec
        && a.min == b.min
        && a.hour == b.hour
        && a.day == b.day
        && a.month == b.month
        && a.year == b.year
        && a.century == b.century
        && a.status_b == b.status_b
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
        if settled(a, snap()?) {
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
