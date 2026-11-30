//! Multi-tenant work-conserving core scheduler and continuous `cgroup v2` active-CPU accounting.
//!
//! Security invariant (Core Scheduling): two sibling hyperthreads on the same physical
//! core NEVER execute tasks belonging to different `TenantId`s simultaneously.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledTask {
    pub task_id: TaskId,
    pub tenant_id: TenantId,
}

#[derive(Debug, Clone)]
pub struct TenantAccounting {
    pub cpu_weight: u32,
    pub user_usec: u64,
    pub system_usec: u64,
    pub idle_wait_usec: u64,
    pub vruntime: u64,
}

impl TenantAccounting {
    pub fn new(cpu_weight: u32) -> Self {
        Self {
            cpu_weight: cpu_weight.clamp(1, 10_000),
            user_usec: 0,
            system_usec: 0,
            idle_wait_usec: 0,
            vruntime: 0,
        }
    }

    #[inline]
    pub fn usage_usec(&self) -> u64 {
        self.user_usec.saturating_add(self.system_usec)
    }

    /// Render Linux `cgroup v2` `cpu.stat` output for continuous active-CPU billing
    /// and `justrust` priority accounting.
    pub fn format_cpu_stat(&self) -> String {
        format!(
            "usage_usec {}\nuser_usec {}\nsystem_usec {}\n",
            self.usage_usec(),
            self.user_usec,
            self.system_usec
        )
    }
}

/// Work-conserving multi-tenant scheduler with strict SMT core-scheduling isolation.
#[derive(Debug, Default)]
pub struct CoreScheduler {
    tenants: BTreeMap<TenantId, TenantAccounting>,
    runqueues: BTreeMap<TenantId, VecDeque<TaskId>>,
}

impl CoreScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a tenant with a `cgroup v2` `cpu.weight` (1..=10000, default 100).
    pub fn register_tenant(&mut self, tenant: TenantId, cpu_weight: u32) {
        self.tenants
            .entry(tenant)
            .or_insert_with(|| TenantAccounting::new(cpu_weight));
        self.runqueues.entry(tenant).or_default();
    }

    /// Enqueue a runnable task for `tenant`.
    pub fn enqueue(&mut self, task_id: TaskId, tenant: TenantId) {
        self.register_tenant(tenant, 100);
        if let Some(q) = self.runqueues.get_mut(&tenant) {
            q.push_back(task_id);
        }
    }

    /// Schedule a physical core's SMT sibling pair `(thread0, thread1)`.
    ///
    /// Invariant: if both `thread0` and `thread1` are `Some`, they ALWAYS have
    /// the exact same `TenantId`. Never co-schedules different tenants on one core.
    pub fn schedule_core_pair(&mut self) -> (Option<ScheduledTask>, Option<ScheduledTask>) {
        // Pick the runnable tenant with the smallest weighted vruntime.
        let best_tenant = self
            .runqueues
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .min_by_key(|(tid, _)| self.tenants.get(tid).map_or(u64::MAX, |a| a.vruntime))
            .map(|(tid, _)| *tid);

        let Some(tid) = best_tenant else {
            return (None, None);
        };

        let q = self.runqueues.get_mut(&tid).expect("tenant runqueue");
        let t0 = q.pop_front().map(|task_id| ScheduledTask {
            task_id,
            tenant_id: tid,
        });
        // Only co-schedule a second task if it belongs to the SAME tenant.
        let t1 = q.pop_front().map(|task_id| ScheduledTask {
            task_id,
            tenant_id: tid,
        });

        (t0, t1)
    }

    /// Record active CPU execution time (microseconds) for `tenant` and advance its vruntime.
    pub fn account_active_cpu(&mut self, tenant: TenantId, user_usec: u64, system_usec: u64) {
        if let Some(acc) = self.tenants.get_mut(&tenant) {
            acc.user_usec = acc.user_usec.saturating_add(user_usec);
            acc.system_usec = acc.system_usec.saturating_add(system_usec);
            let delta = user_usec.saturating_add(system_usec);
            let weighted = (delta.saturating_mul(100)) / (acc.cpu_weight as u64).max(1);
            acc.vruntime = acc.vruntime.saturating_add(weighted.max(1));
        }
    }

    /// Record blocked/idle wait time (e.g., waiting on LLM stream); does NOT bill active CPU.
    pub fn account_idle_wait(&mut self, tenant: TenantId, wait_usec: u64) {
        if let Some(acc) = self.tenants.get_mut(&tenant) {
            acc.idle_wait_usec = acc.idle_wait_usec.saturating_add(wait_usec);
        }
    }

    pub fn accounting(&self, tenant: TenantId) -> Option<&TenantAccounting> {
        self.tenants.get(&tenant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_cross_tenant_smt_invariant() {
        let mut sched = CoreScheduler::new();
        let a = TenantId(1);
        let b = TenantId(2);
        sched.enqueue(TaskId(10), a);
        sched.enqueue(TaskId(20), b);

        // Tenant A has 1 task, Tenant B has 1 task: sibling hyperthread MUST stay idle
        // rather than co-scheduling A and B on the same physical core.
        let (t0, t1) = sched.schedule_core_pair();
        assert_eq!(
            t0,
            Some(ScheduledTask {
                task_id: TaskId(10),
                tenant_id: a
            })
        );
        assert_eq!(
            t1, None,
            "must never co-schedule different tenants on SMT siblings"
        );

        // Next physical core picks Tenant B.
        let (t2, t3) = sched.schedule_core_pair();
        assert_eq!(
            t2,
            Some(ScheduledTask {
                task_id: TaskId(20),
                tenant_id: b
            })
        );
        assert_eq!(t3, None);
    }

    #[test]
    fn work_conserving_burst_and_cgroup_cpu_stat() {
        let mut sched = CoreScheduler::new();
        let a = TenantId(1);
        sched.register_tenant(a, 200);
        sched.enqueue(TaskId(1), a);
        sched.enqueue(TaskId(2), a);

        // Same tenant's 2 tasks CAN co-schedule on both SMT siblings of one core.
        let (t0, t1) = sched.schedule_core_pair();
        assert_eq!(t0.unwrap().tenant_id, a);
        assert_eq!(t1.unwrap().tenant_id, a);

        sched.account_active_cpu(a, 1_500, 300);
        sched.account_idle_wait(a, 5_000_000); // 5s blocked on LLM stream
        let acc = sched.accounting(a).unwrap();
        assert_eq!(acc.usage_usec(), 1_800);
        assert_eq!(
            acc.format_cpu_stat(),
            "usage_usec 1800\nuser_usec 1500\nsystem_usec 300\n"
        );
    }
}
