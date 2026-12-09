use crate::proc::{EAGAIN, ProcessTable};
use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::vfs::CowVfs;

pub(super) fn either_zero_limit_denies_root_admission() {
    let tenant = TenantId(7);
    for (running, entries) in [(1, 0), (0, 1), (1, 1)] {
        let mut table = ProcessTable::with_limits(running, entries);
        let spawn = table.spawn_root(tenant, CowVfs::new(4096), SandboxRng::from_hardware());
        if running == 0 || entries == 0 {
            assert_eq!(spawn, Err(-EAGAIN), "limits ({running}, {entries})");
            assert_eq!(table.tenant_pid_count(tenant), 0);
            assert!(table.render_cgroup_procs(tenant).is_empty());
            assert!(table.get(1).is_none());
        } else {
            let pid = spawn.expect("one slot in each quota admits a root");
            assert!(table.get(pid).is_some());
            assert_eq!(table.tenant_pid_count(tenant), 1);
        }
    }
}
