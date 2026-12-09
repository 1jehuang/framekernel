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
