"""Tripwire for the single-writer premise of SessionChain, not a Rust parser."""
from pathlib import Path
import re

ADAPTER = '''fn advance_session(slot: &AtomicU64) -> Option<u64> {
    let mut current = slot.load(Ordering::Acquire);
    loop {
        let next = session_step::next(current)?;
        match slot.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(next),
            Err(now) => current = now,
        }
    }
}'''
INIT = '''static SESSION: AtomicU64 = AtomicU64::new(BOOT_TENANT);
#[path = "session_step.rs"]
mod session_step;
const _: () = assert!(NO_TENANT == 0 && BOOT_TENANT == 1 && MAX_TENANT == 0xffff_ffff_ffff);'''
ISSUE = '''pub fn try_begin_session() -> Option<u64> {
    advance_session(&SESSION)
}'''
READ = '''pub fn session_tenant() -> u64 {
    SESSION.load(Ordering::Acquire)
}'''
SET = """pub fn set_cpu_tenant(t: u64) {
    let t = session_step::dispatched(t).unwrap_or(NO_TENANT);
    CPU_TENANT[cpu_id()].store(t, Ordering::Release);
}"""
TOKEN = """pub struct DispatchTenant(u64);

impl DispatchTenant {
    pub fn checked(raw: u64) -> Option<Self> {
        session_step::dispatched(raw).map(Self)
    }

    pub fn bind(self) {
        set_cpu_tenant(self.0);
    }
}"""
RAW = """pub fn dispatch_override() -> u64 {
    CPU_TENANT[cpu_id()].load(Ordering::Acquire)
}"""
GATE = """pub fn gate_tenant(cpu: usize) -> u64 {
    let t = CPU_TENANT[cpu.min(MAX_CPUS - 1)].load(Ordering::Acquire);
    session_step::dispatched(t).unwrap_or_else(session_tenant)
}"""
KANI = '#[cfg(kani)]\nmod core_sched_proofs {'


def check(src):
    for site in (INIT, ADAPTER, ISSUE, READ, SET, TOKEN, RAW, GATE, KANI):
        if src.count(site) != 1:
            raise ValueError('review session site: ' + site.splitlines()[0])
    # The two Kani stores simulate separate owners. Bind both to that module,
    # rather than allowing arbitrary writers anywhere below a cfg marker.
    start = src.index(KANI)
    end = src.index('\n}', start)
    for arg in 'ab':
        store = f'SESSION.store({arg}, Ordering::Release);'
        if src[start:end].count(store) != 1:
            raise ValueError('review Kani session store')
    if len(re.findall(r'\bCPU_TENANT\b', src)) != 4:
        raise ValueError('unexpected CPU_TENANT reference')
    if len(re.findall(r'\bSESSION\b', src)) != 5:
        raise ValueError('unexpected SESSION reference or alias')


def main():
    tasks = Path('crates/kernel/src/linux_abi/tasks.rs').read_text()
    lease = Path('crates/kernel/src/linux_abi/tasks/lease.rs').read_text()
    for source, anchor in [
        (Path('crates/kernel/src/lib.rs').read_text(),
         'let status = hal::percpu::with_dispatch_tenant(tenant, || {\n        stats::user(|| {\n            hal::syscall::enter_user_mode('),
        (tasks, 'self.gate_identity = hal::percpu::gate_tenant(hal::percpu::cpu_id());'),
        (tasks, 'self.gate_identity = hal::percpu::NO_TENANT;'),
        (tasks, 'hal::percpu::DispatchTenant::checked(self.gate_identity)'),
        (tasks, 'Self(mm::current_domain(), hal::percpu::dispatch_override())'),
        (tasks, 'hal::percpu::set_cpu_tenant(self.1);'),
        (tasks, 'let _restore = RestoreIdleDomain::capture();'),
        (tasks, 'let Some(gate) = s.life.ap_gate() else {\n                hal::trap::set_ap_preempt_tick(AP_TICK, false);\n                return;\n            };\n            let Some(k) = s.rq.pick_next_on(cpu, now_ns()) else {'),
        (lease, 'let gate = s.life.ap_gate()?;\n        let domain = revalidate(&s, c, epoch, pid)?;'),
        (tasks, 'gate.bind();\n            let regs = unpark_into'),
        (lease, 'gate.bind();\n        mm::set_current_domain(domain);'),
    ]:
        if source.count(anchor) != 1:
            raise SystemExit('review AP dispatch binding: ' + anchor)
    src = Path('crates/hal/src/percpu.rs').read_text()
    check(src)
    mutants = [
        (TOKEN, TOKEN.replace('session_step::dispatched(raw).map(Self)', 'Some(Self(raw))')),
        (TOKEN, TOKEN.replace('set_cpu_tenant(self.0)', 'set_cpu_tenant(1)')),
        (SET, SET.replace('cpu_id()', '0')),
        (RAW, RAW.replace('cpu_id()', '0')),
        ('CPU_TENANT[cpu.min(MAX_CPUS - 1)]', 'CPU_TENANT[0]'),
        ('session_step::dispatched(t).unwrap_or_else(session_tenant)', 'session_tenant()'),
        ('AtomicU64::new(BOOT_TENANT)', 'AtomicU64::new(0)'),
        ('session_step.rs', 'other.rs'),
        ('return Some(next)', 'return Some(current)'),
        ('Err(now) => current = now', 'Err(now) => return Some(next)'),
        ('advance_session(&SESSION)', 'advance_session(&SESSION).or(Some(1))'),
        ('SESSION.load(Ordering::Acquire)', 'SESSION.load(Ordering::Relaxed)'),
        (KANI, 'mod core_sched_proofs {'),
        (READ, READ + '\nfn reset() { SESSION.store(1, Ordering::Release); }'),
        (READ, READ + '\nfn alias() { let slot = &SESSION; }'),
    ]
    for old, new in mutants:
        if src.count(old) != 1:
            raise SystemExit('ambiguous session mutation: ' + old)
        try:
            check(src.replace(old, new))
        except ValueError:
            continue
        raise SystemExit('survived: ' + new)
    print(f'Session publication sites: rejected {len(mutants)} mutations')


if __name__ == '__main__':
    main()
