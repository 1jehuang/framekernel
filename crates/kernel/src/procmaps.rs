//! Linux-exact `/proc/<pid>/maps` and `/proc/<pid>/statm` rendering.
//!
//! Pure formatting over a sorted mapping set, so the byte layout can be
//! checked on the host against lines captured from Linux
//! (`fs/proc/task_mmu.c`: `show_vma_header_prefix` then `seq_pad`).

use alloc::string::String;
use core::fmt::Write;

/// One `maps` line: `[start, end)`, protection, private/shared, and backing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapLine<'a> {
    pub start: u64,
    pub end: u64,
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub shared: bool,
    /// File offset in bytes (`vm_pgoff << PAGE_SHIFT`); 0 for anonymous.
    pub offset: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub inode: u64,
    /// Path or pseudo-name (`[heap]`, `[stack]`, `[vdso]`); empty if none.
    pub name: &'a str,
}

/// Width `show_map_vma` pads the header to before the name
/// (`seq_setwidth(m, 25 + sizeof(void *) * 6 - 1)`).
const NAME_COLUMN: usize = 25 + 8 * 6 - 1;

/// Append one Linux-format line (with trailing newline) to `out`.
pub fn render_line(out: &mut String, l: &MapLine<'_>) {
    let line_start = out.len();
    let _ = write!(
        out,
        "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {} ",
        l.start,
        l.end,
        if l.read { 'r' } else { '-' },
        if l.write { 'w' } else { '-' },
        if l.exec { 'x' } else { '-' },
        if l.shared { 's' } else { 'p' },
        l.offset,
        l.dev_major,
        l.dev_minor,
        l.inode,
    );
    if !l.name.is_empty() {
        // seq_pad: spaces up to the column, then one more separator.
        let used = out.len() - line_start;
        for _ in used..NAME_COLUMN {
            out.push(' ');
        }
        out.push(' ');
        out.push_str(l.name);
    }
    out.push('\n');
}

/// Render a full `maps` file from lines already sorted by address.
pub fn render_maps(lines: &[MapLine<'_>]) -> String {
    let mut out = String::new();
    for l in lines {
        render_line(&mut out, l);
    }
    out
}

/// `/proc/<pid>/statm` fields, all in pages (`task_statm`): size resident
/// shared text lib data dt. `lib` and `dt` are always 0 on Linux >= 2.6.
pub fn render_statm(size: u64, resident: u64, shared: u64, text: u64, data: u64) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{size} {resident} {shared} {text} 0 {data} 0");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anon(start: u64, end: u64, rwx: &str, name: &'static str) -> MapLine<'static> {
        let b = rwx.as_bytes();
        MapLine {
            start,
            end,
            read: b[0] == b'r',
            write: b[1] == b'w',
            exec: b[2] == b'x',
            shared: b[3] == b's',
            offset: 0,
            dev_major: 0,
            dev_minor: 0,
            inode: 0,
            name,
        }
    }

    /// Lines captured from Linux 7.0.0-1018-aws (`cat -A` of /proc/self/maps)
    /// for the same mapping set, including the trailing space on unnamed
    /// mappings and the 73-column name alignment.
    #[test]
    fn matches_host_linux_render() {
        let exe = MapLine {
            offset: 0x1000,
            dev_major: 0x103,
            dev_minor: 1,
            inode: 34653,
            name: "/tmp/maps",
            ..anon(0x5b86_3a56_1000, 0x5b86_3a56_2000, "r-xp", "")
        };
        let libc = MapLine {
            offset: 0x1b_1000,
            dev_major: 0x103,
            dev_minor: 1,
            inode: 6439,
            name: "/usr/lib/x86_64-linux-gnu/libc.so.6",
            ..anon(0x748f_88db_1000, 0x748f_88e0_0000, "r--p", "")
        };
        let shm = MapLine {
            dev_minor: 1,
            inode: 9372,
            name: "/dev/zero (deleted)",
            ..anon(0x748f_88f7_c000, 0x748f_88f7_d000, "r-xs", "")
        };
        let lines = [
            exe,
            anon(0x5b86_4ce3_3000, 0x5b86_4ce5_4000, "rw-p", "[heap]"),
            libc,
            anon(0x748f_88e0_6000, 0x748f_88e1_3000, "rw-p", ""),
            anon(0x748f_88f7_b000, 0x748f_88f7_c000, "---p", ""),
            shm,
            anon(0x748f_88f8_8000, 0x748f_88f8_a000, "r-xp", "[vdso]"),
            anon(0x7ffd_20ec_8000, 0x7ffd_20ee_9000, "rw-p", "[stack]"),
            anon(
                0xffff_ffff_ff60_0000,
                0xffff_ffff_ff60_1000,
                "--xp",
                "[vsyscall]",
            ),
        ];
        let want = "\
5b863a561000-5b863a562000 r-xp 00001000 103:01 34653                     /tmp/maps
5b864ce33000-5b864ce54000 rw-p 00000000 00:00 0                          [heap]
748f88db1000-748f88e00000 r--p 001b1000 103:01 6439                      /usr/lib/x86_64-linux-gnu/libc.so.6
748f88e06000-748f88e13000 rw-p 00000000 00:00 0 
748f88f7b000-748f88f7c000 ---p 00000000 00:00 0 
748f88f7c000-748f88f7d000 r-xs 00000000 00:01 9372                       /dev/zero (deleted)
748f88f88000-748f88f8a000 r-xp 00000000 00:00 0                          [vdso]
7ffd20ec8000-7ffd20ee9000 rw-p 00000000 00:00 0                          [stack]
ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]
";
        assert_eq!(render_maps(&lines), want);
    }

    #[test]
    fn short_addresses_are_zero_padded_to_eight_digits() {
        let mut s = String::new();
        render_line(&mut s, &anon(0x40_0000, 0x40_1000, "r--p", ""));
        assert_eq!(s, "00400000-00401000 r--p 00000000 00:00 0 \n");
    }

    #[test]
    fn statm_matches_linux_field_order() {
        // Host Linux printed "678 418 394 1 0 91 0" for the same probe.
        assert_eq!(render_statm(678, 418, 394, 1, 91), "678 418 394 1 0 91 0\n");
    }
}
