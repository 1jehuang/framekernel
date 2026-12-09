//! Test-only census of the active primary root and its user-accessible tables.
//! Never descend into kernel mappings, huge leaves or level-one PTEs.
pub fn visit_active_user_tables(mut visit: impl FnMut(u64)) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use super::{FLAG_HUGE, FLAG_PRESENT, FLAG_USER, walk::TableMemory, x86_64::ActiveTables};
        fn descend(table: u64, level: usize, visit: &mut impl FnMut(u64)) {
            visit(table);
            if level == 1 {
                return;
            }
            for i in 0..if level == 4 { 256 } else { 512 } {
                let e = ActiveTables.read(table, i);
                if e & (FLAG_PRESENT | FLAG_USER | FLAG_HUGE) == FLAG_PRESENT | FLAG_USER {
                    descend(e & 0x000f_ffff_ffff_f000, level - 1, visit);
                }
            }
        }
        descend(super::active_pml4(), 4, &mut visit);
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    let _ = &mut visit;
}

/// Visit the active primary root, user tables and backed 4 KiB user leaves.
/// Returns false on huge mappings (the fixture cannot classify their aliases).
pub fn visit_active_user_frames(mut visit: impl FnMut(u64, bool)) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        use super::{
            FLAG_HUGE, FLAG_PRESENT, FLAG_USER, leaf_live, walk::TableMemory, x86_64::ActiveTables,
        };
        fn walk(table: u64, level: usize, visit: &mut impl FnMut(u64, bool)) -> bool {
            visit(table, true);
            for i in 0..if level == 4 { 256 } else { 512 } {
                let entry = ActiveTables.read(table, i);
                if entry & FLAG_USER == 0 {
                    continue;
                }
                let frame = entry & 0x000f_ffff_ffff_f000;
                if level == 1 {
                    if leaf_live(entry) {
                        visit(frame, false);
                    }
                } else if entry & FLAG_PRESENT != 0
                    && (entry & FLAG_HUGE != 0 || !walk(frame, level - 1, visit))
                {
                    return false;
                }
            }
            true
        }
        walk(super::active_pml4(), 4, &mut visit)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = &mut visit;
        false
    }
}

/// Single-vCPU retained fixture only. Inspect selected backed leaves in the
/// active root, never a caller-supplied physical address. No bytes escape.
pub fn count_zero_leaves(marks: &mut [u8], eligible: u8) -> (usize, usize, bool) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
    {
        let (mut zero, mut nonzero) = (0, 0);
        let complete = visit_active_user_frames(|frame, table| {
            if table || eligible == 0 {
                return;
            }
            let Some(mark) = marks.get_mut((frame >> 12) as usize) else {
                return;
            };
            if *mark != eligible {
                return;
            }
            *mark = 0; // Consume each selected physical identity once.
            let clear = (0..512).all(|i| {
                // SAFETY: frame is a backed, aligned user RAM leaf of the active
                // root. The fixture has one stopped user CPU, holds the snapshot
                // and scheduler locks and invokes no caller code during the scan.
                unsafe { crate::phys::ptr::<u64>(frame).add(i).read_volatile() == 0 }
            });
            if clear {
                zero += 1;
            } else {
                nonzero += 1;
            }
        });
        (zero, nonzero, complete)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
    {
        let _ = (marks, eligible);
        (0, 0, false)
    }
}
