//! Safe multi-tenant process table, `fork`/`wait4` lifecycle, and `cgroup v2` / `procfs` views.
//!
//! Strictly `#![forbid(unsafe_code)]`. Enforces per-tenant PID quotas at creation time
//! and guarantees mandatory CSPRNG re-seeding + O(1) CoW VFS isolation on every fork.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::vfs::CowVfs;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcCpuStat {
    pub user_usec: u64,
    pub system_usec: u64,
}

pub type Pid = u64;

/// Linux `errno` values for process management.
pub const EAGAIN: i64 = 11;
pub const ECHILD: i64 = 10;
pub const ESRCH: i64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcState {
    Running,
    Exited(i32),
}

pub struct ProcessEntry {
    pub pid: Pid,
    pub ppid: Pid,
    pub tenant: TenantId,
    pub state: ProcState,
    // Only running entries own a workspace and generator.
    live: Option<(CowVfs, SandboxRng)>,
    pub cpu_stat: ProcCpuStat,
}

/// Multi-tenant process table enforcing per-tenant PID quotas in O(1).
pub struct ProcessTable {
    next_pid: Pid,
    max_pids_per_tenant: usize,
    max_entries_per_tenant: usize,
    entries_per_tenant: BTreeMap<TenantId, usize>,
    procs: BTreeMap<Pid, ProcessEntry>,
    running_per_tenant: BTreeMap<TenantId, usize>,
}

impl ProcessTable {
    pub fn new(max_pids_per_tenant: usize) -> Self {
        // Leave room for one full generation of exited processes awaiting wait4.
        Self::with_limits(max_pids_per_tenant, max_pids_per_tenant.saturating_mul(2))
    }

    pub fn with_limits(max_pids_per_tenant: usize, max_entries_per_tenant: usize) -> Self {
        Self {
            max_entries_per_tenant,
            entries_per_tenant: BTreeMap::new(),
            next_pid: 1,
            max_pids_per_tenant,
            procs: BTreeMap::new(),
            running_per_tenant: BTreeMap::new(),
        }
    }

    #[inline]
    pub fn tenant_pid_count(&self, tenant: TenantId) -> usize {
        self.running_per_tenant.get(&tenant).copied().unwrap_or(0)
    }

    /// Spawn an initial root process for a tenant.
    pub fn spawn_root(
        &mut self,
        tenant: TenantId,
        vfs: CowVfs,
        rng: SandboxRng,
    ) -> Result<Pid, i64> {
        if self.tenant_pid_count(tenant) >= self.max_pids_per_tenant
            || self.entries_per_tenant.get(&tenant).copied().unwrap_or(0) >= self.max_entries_per_tenant
        {
            return Err(-EAGAIN);
        }
        let pid = self.next_pid;
        self.next_pid += 1;
        self.procs.insert(
            pid,
            ProcessEntry {
                pid,
                ppid: 0,
                tenant,
                state: ProcState::Running,
                live: Some((vfs, rng)),
                cpu_stat: ProcCpuStat::default(),
            },
        );
        *self.entries_per_tenant.entry(tenant).or_insert(0) += 1;
        *self.running_per_tenant.entry(tenant).or_insert(0) += 1;
        Ok(pid)
    }

    /// Fork `parent_pid`: enforces PID quota, performs O(1) CoW VFS fork, and
    /// mandatorily re-seeds the child's CSPRNG before returning.
    pub fn fork_process(&mut self, parent_pid: Pid) -> Result<Pid, i64> {
        let parent = self.procs.get(&parent_pid).ok_or(-ESRCH)?;
        if parent.state != ProcState::Running {
            return Err(-ESRCH);
        }
        let tenant = parent.tenant;
        if self.tenant_pid_count(tenant) >= self.max_pids_per_tenant
            || self.entries_per_tenant.get(&tenant).copied().unwrap_or(0) >= self.max_entries_per_tenant
        {
            return Err(-EAGAIN);
        }
        let parent = self.procs.get_mut(&parent_pid).ok_or(-ESRCH)?;
        let (vfs, rng) = parent.live.as_mut().ok_or(-ESRCH)?;
        let child_vfs = vfs.fork();
        let child_rng = rng.fork();

        let pid = self.next_pid;
        self.next_pid += 1;
        self.procs.insert(
            pid,
            ProcessEntry {
                pid,
                ppid: parent_pid,
                tenant,
                state: ProcState::Running,
                live: Some((child_vfs, child_rng)),
                cpu_stat: ProcCpuStat::default(),
            },
        );
        *self.entries_per_tenant.entry(tenant).or_insert(0) += 1;
        *self.running_per_tenant.entry(tenant).or_insert(0) += 1;
        Ok(pid)
    }

    /// Mark a process exited with `code`.
    pub fn exit_process(&mut self, pid: Pid, code: i32) -> Result<(), i64> {
        let proc = self.procs.get_mut(&pid).ok_or(-ESRCH)?;
        if proc.state == ProcState::Running {
            if let Some(cnt) = self.running_per_tenant.get_mut(&proc.tenant) {
                *cnt = cnt.saturating_sub(1);
            }
            proc.live = None;
            proc.state = ProcState::Exited(code);
        }
        Ok(())
    }

    /// Reap an exited child of `parent_pid` (Linux `wait4` semantics).
    pub fn wait4(&mut self, parent_pid: Pid, target_pid: i64) -> Result<(Pid, i32), i64> {
        let found = self
            .procs
            .values()
            .find(|p| {
                p.ppid == parent_pid
                    && (target_pid <= 0 || p.pid == target_pid as Pid)
                    && matches!(p.state, ProcState::Exited(_))
            })
            .map(|p| {
                let code = match p.state {
                    ProcState::Exited(c) => c,
                    ProcState::Running => 0,
                };
                (p.pid, code, p.tenant)
            });

        if let Some((pid, code, tenant)) = found {
            let count = self.entries_per_tenant.get_mut(&tenant).expect("retained process charge");
            *count -= 1;
            if *count == 0 {
                self.entries_per_tenant.remove(&tenant);
                self.running_per_tenant.remove(&tenant);
            }
            self.procs.remove(&pid);
            Ok((pid, code))
        } else {
            Err(-ECHILD)
        }
    }

    pub fn get(&self, pid: Pid) -> Option<&ProcessEntry> {
        self.procs.get(&pid)
    }

    pub fn get_mut(&mut self, pid: Pid) -> Option<&mut ProcessEntry> {
        self.procs.get_mut(&pid)
    }

    /// Render Linux `cgroup v2` `/sys/fs/cgroup/cpu.stat` for a tenant.
    pub fn render_cgroup_cpu_stat(&self, tenant: TenantId) -> String {
        let mut user_usec = 0u64;
        let mut system_usec = 0u64;
        for p in self.procs.values().filter(|p| p.tenant == tenant) {
            user_usec = user_usec.saturating_add(p.cpu_stat.user_usec);
            system_usec = system_usec.saturating_add(p.cpu_stat.system_usec);
        }
        let usage_usec = user_usec.saturating_add(system_usec);
        format!("usage_usec {usage_usec}\nuser_usec {user_usec}\nsystem_usec {system_usec}\n")
    }

    /// Render Linux `cgroup v2` `/sys/fs/cgroup/cgroup.procs` for a tenant.
    pub fn render_cgroup_procs(&self, tenant: TenantId) -> String {
        let pids: Vec<String> = self
            .procs
            .values()
            .filter(|p| p.tenant == tenant && p.state == ProcState::Running)
            .map(|p| format!("{}", p.pid))
            .collect();
        if pids.is_empty() {
            String::new()
        } else {
            format!("{}\n", pids.join("\n"))
        }
    }
}

/// Guest boot regression: weak references witness ownership without extending it.
pub(crate) fn check_exit_workspace_ownership() -> Result<(), &'static str> {
    use alloc::sync::Arc;
    zero_limits::either_zero_limit_denies_root_admission();
    let mut table = ProcessTable::new(2);
    let mut workspace = CowVfs::new(65536);
    workspace
        .write_file("/workspace", "shared", b"parent data")
        .map_err(|_| "seed shared")?;
    let parent = table
        .spawn_root(TenantId(1), workspace, SandboxRng::from_hardware())
        .map_err(|_| "spawn parent")?;
    let child = table.fork_process(parent).map_err(|_| "fork child")?;
    let (private, shared, private_page, shared_page) = {
        let (vfs, _) = table
            .get_mut(child)
            .and_then(|p| p.live.as_mut())
            .ok_or("child not live")?;
        let seed: &[u8] = if cfg!(all(
            feature = "exit-frame-probe",
            any(target_os = "uefi", target_os = "none")
        )) {
            &[0xa5; 4096]
        } else {
            b"child data"
        };
        vfs.write_file("/workspace", "private", seed)
            .map_err(|_| "seed private")?;
        let private = vfs
            .read_file("/workspace", "private")
            .map_err(|_| "read private")?;
        let shared = vfs
            .read_file("/workspace", "shared")
            .map_err(|_| "read shared")?;
        (
            Arc::downgrade(&private),
            Arc::downgrade(&shared),
            private
                .exit_selftest_page()
                .ok_or("expected one private page")?,
            shared
                .exit_selftest_page()
                .ok_or("expected one shared page")?,
        )
    };
    if private.upgrade().is_none() {
        return Err("private file not held before exit");
    }
    if private_page.upgrade().is_none() || private_page.ptr_eq(&shared_page) {
        return Err("private backing page missing or shared before exit");
    }
    // Capture identity without retaining a strong owner or reporting an address.
    #[cfg(all(
        feature = "exit-frame-probe",
        any(target_os = "uefi", target_os = "none")
    ))]
    let private_frame = {
        let page = private_page.upgrade().ok_or("private page lost")?;
        if page.as_slice() != [0xa5; 4096].as_slice() {
            return Err("private frame not fully seeded before exit");
        }
        page.phys()
    };
    table.exit_process(child, 17).map_err(|_| "exit child")?;
    if private.upgrade().is_some() {
        return Err("private file still held before reap");
    }
    if private_page.upgrade().is_some() {
        return Err("private backing page still held before reap");
    }
    #[cfg(all(feature = "exit-frame-probe", any(target_os = "uefi", target_os = "none")))]
    {
        // Keep misses live so a first-fit allocator cannot hand back the same
        // unrelated free frame on every attempt. Never scan to exhaustion.
        let mut probes = Vec::with_capacity(16);
        let mut reused = false;
        for _ in 0..16 {
            let probe = hal::pagebuf::PageBuf::new_zeroed().ok_or("exit probe allocation")?;
            if probe.phys() == private_frame {
                if probe.as_slice().iter().any(|byte| *byte != 0) {
                    return Err("reissued private file frame was not zeroed");
                }
                reused = true;
                break;
            }
            probes.push(probe);
        }
        if !reused {
            return Err("private frame not reissued within 16 probes before reap");
        }
        crate::kprintln!("exit frame probe: exact private frame reissued before reap; all 4096 bytes zero");
    }
    let (vfs, _) = table
        .get(parent)
        .and_then(|p| p.live.as_ref())
        .ok_or("parent not live")?;
    let file = vfs
        .read_file("/workspace", "shared")
        .map_err(|_| "parent read")?;
    if !Arc::ptr_eq(&file, &shared.upgrade().ok_or("shared file lost")?)
        || file.as_ref() != b"parent data"
    {
        return Err("parent shared file changed");
    }
    if !shared_page.ptr_eq(&file.exit_selftest_page().ok_or("missing parent page")?) {
        return Err("parent shared backing page changed before reap");
    }
    if table.wait4(parent, child as i64) != Ok((child, 17)) {
        return Err("exit status lost");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_isolates_vfs_reseeds_rng_and_wait4_reaps() {
        let mut table = ProcessTable::new(4);
        let mut vfs = CowVfs::new(4096);
        vfs.write_file("/workspace", "a.txt", b"parent").unwrap();
        let rng = SandboxRng::from_hardware();

        let p1 = table.spawn_root(TenantId(1), vfs, rng).unwrap();
        let p2 = table.fork_process(p1).unwrap();

        // Child mutates its CoW VFS; parent must remain untouched.
        table
            .get_mut(p2)
            .unwrap()
            .live.as_mut().unwrap().0
            .write_file("/workspace", "a.txt", b"child")
            .unwrap();
        assert_eq!(
            &*table
                .get(p1)
                .unwrap()
                .live.as_ref().unwrap().0
                .read_file("/workspace", "a.txt")
                .unwrap(),
            b"parent"
        );
        assert_eq!(
            &*table
                .get(p2)
                .unwrap()
                .live.as_ref().unwrap().0
                .read_file("/workspace", "a.txt")
                .unwrap(),
            b"child"
        );

        // Mandatory CSPRNG divergence after fork.
        let r1 = table.get_mut(p1).unwrap().live.as_mut().unwrap().1.next_u64();
        let r2 = table.get_mut(p2).unwrap().live.as_mut().unwrap().1.next_u64();
        assert_ne!(r1, r2);

        // Exit + wait4 reaping.
        table.exit_process(p2, 7).unwrap();
        assert_eq!(table.wait4(p1, -1), Ok((p2, 7)));
        assert_eq!(table.wait4(p1, -1), Err(-ECHILD));
    }

    #[test]
    fn process_table_cpu_stat_saturates_without_charging_peers() {
        let mut table = ProcessTable::new(2);
        let a = table
            .spawn_root(TenantId(9), CowVfs::new(4096), SandboxRng::from_hardware())
            .unwrap();
        let b = table.fork_process(a).unwrap();
        let peer = table
            .spawn_root(TenantId(10), CowVfs::new(4096), SandboxRng::from_hardware())
            .unwrap();
        table.get_mut(peer).unwrap().cpu_stat.user_usec = 7;
        table.get_mut(a).unwrap().cpu_stat.user_usec = u64::MAX - 1;
        table.get_mut(b).unwrap().cpu_stat.system_usec = 2;
        assert_eq!(
            table.render_cgroup_cpu_stat(TenantId(9)),
            format!(
                "usage_usec {}\nuser_usec {}\nsystem_usec 2\n",
                u64::MAX,
                u64::MAX - 1
            )
        );
        table.get_mut(b).unwrap().cpu_stat.user_usec = 2;
        table.get_mut(a).unwrap().cpu_stat.system_usec = u64::MAX;
        assert_eq!(
            table.render_cgroup_cpu_stat(TenantId(9)),
            format!("usage_usec {0}\nuser_usec {0}\nsystem_usec {0}\n", u64::MAX)
        );
        assert_eq!(
            table.render_cgroup_cpu_stat(TenantId(10)),
            "usage_usec 7\nuser_usec 7\nsystem_usec 0\n"
        );
    }

    #[test]
    fn pid_quota_and_cgroup_v2_cpu_stat() {
        let mut table = ProcessTable::new(2);
        let p1 = table
            .spawn_root(TenantId(9), CowVfs::new(4096), SandboxRng::from_hardware())
            .unwrap();
        let p2 = table.fork_process(p1).unwrap();
        // 3rd concurrent PID for TenantId(9) must fail with -EAGAIN.
        assert_eq!(table.fork_process(p1), Err(-EAGAIN));

        table.get_mut(p1).unwrap().cpu_stat.user_usec = 1200;
        table.get_mut(p2).unwrap().cpu_stat.system_usec = 300;
        let stat = table.render_cgroup_cpu_stat(TenantId(9));
        assert!(stat.contains("usage_usec 1500\n"));
        assert!(stat.contains("user_usec 1200\n"));
        assert!(stat.contains("system_usec 300\n"));

        let procs = table.render_cgroup_procs(TenantId(9));
        assert_eq!(procs, "1\n2\n");
    }
}

mod zero_limits;
