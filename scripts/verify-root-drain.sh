#!/usr/bin/env bash
# The source checks pin the proof adapters, not scheduler quiescence or atomics.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 - <<'PY'
from pathlib import Path
s = ' '.join(Path('crates/kernel/src/linux_abi/tasks.rs').read_text().split())
for clause in (
    's.rq.retry_before_block(cur.pid, on, syscall_wake_seq(cpu))',
    'self.cpu_base_ns = 0;',
    's.life.cpu_base_ns = crate::clock::tsc_to_ns(u.saturating_add(k));',
    'self.life.root?; self.rq.charge(now); Some(crate::cpu_acct::charge_step( self.life.cpu_base_ns, 0, self.rq.total_cpu_ns(), ))',
    'pub(crate) fn session_usage_ns() -> Option<u64> { let mut s = SCHED.lock(); s.usage_at(now_ns()) }',
    'if !s.life.adopt(proc.pid, mm::current_domain(), paging::active_pml4()) { return Err(-EAGAIN); }',
    'if root_drain::must_recall(nonpriv, proc.runnable.len(), proc.leased.len()) { let mut scheduler = SCHED.lock(); lease::recall_into(&mut scheduler, proc); if proc.runnable.is_empty() { return FutexWait::Act(SyscallAction::Return(-EAGAIN)); } } let shared = nonpriv && proc.runnable.is_empty();',
    'static NEXT: AtomicU64 = AtomicU64::new(1); let Ok(epoch) = NEXT.fetch_update(Ordering::Relaxed, Ordering::Relaxed, root_drain::next_serial) else { return false; }; self.lease_epoch = epoch;',
    'let ticket = root_drain::issue(self.root, self.lease_epoch, self.draining, pid)?; self.draining = true; Some(ticket)',
    'fn finish_drain(&mut self, ticket: root_drain::Ticket) -> bool { if !root_drain::accepts(self.root, self.lease_epoch, self.draining, ticket) { return false; }',
    'fn finish_root_drain(&mut self, ticket: root_drain::Ticket) { if !self.life.finish_drain(ticket) { return; }',
):
    if s.count(clause) != 1:
        raise SystemExit('review scheduler drain adapter: ' + clause)
# Pin the successful rotation path. A missed lock is not a dispatch.
turn_path = (
    'if let Some((regs, pml4)) = lease::take(cpu) { hal::trap::set_ap_preempt_tick(AP_TICK, true); '
    'if hal::syscall::try_resume_user(&regs, pml4, super::handle_syscall).is_err() { lease::refused_entry(cpu); } '
    'let k = hal::tlb::kernel_root(); if k != 0 && paging::active_pml4() != k { paging::switch_pml4(k); } '
    '// Off the leased root: a `reclaim` may free it now. lease::left(cpu); continue; }',
    'let mut dead = g.take().expect("current"); exit_cpu(&mut s, hal::percpu::cpu_id(), &mut dead);',
    'fn exit_cpu(s: &mut Sched, cpu: usize, dead: &mut ProcessContext) { '
    'if let Some(mark) = s.doom.get_mut(cpu) { root_drain::take_tick_kill(mark, Some(dead.pid)); } '
    'off_cpu(s, dead); }',
    's.parked.insert(pid, slot); if !preempt && s.doom[cpu] == Some(pid) {',
    'pub(super) fn vfork_process(child_stack: u64) -> SyscallAction { '
    'let mut regs = hal::syscall::current_user_regs(); let mut g = cur_proc().lock(); '
    'let mut s = SCHED.lock(); let Some(parent) = g.as_mut() else { '
    'return SyscallAction::Return(-ENOSYS); }; if let Err(e) = ensure_session(parent, &mut s) { return SyscallAction::Return(e); } '
    '// Keep a marked parent current until its tick consumes the CPU-local kill. '
    '// SCHED stays locked from this check through child publication. '
    'if !root_drain::preemptible(&s.doom, hal::percpu::cpu_id(), parent.pid) { '
    'return SyscallAction::Return(-EAGAIN); } let built = crate::quota::TaskLedger::attempt(',
    'let mut g = cur_proc().lock(); let mut s = SCHED.lock(); let Some(cur) = g.as_mut() else { return '
    'Switch::Keep; }; if let Err(e) = ensure_session(cur, &mut s) { return Switch::Denied(e); } let key = (cur.pid, 0); let cpu = '
    'hal::percpu::cpu_id(); // A remote kill can arrive after the slice check dropped SCHED. Do // not '
    'park or migrate its target away from the CPU-local mark. Both // timer and syscall slice checks use '
    'this path, so keep the task and // let its next tick consume the mark instead of returning a HAL '
    'sentinel. if preempt && !root_drain::preemptible(&s.doom, cpu, cur.pid) { return Switch::Keep; } // '
    "Before this CPU's own IO wake below, which must not count as missed. let raced = "
    'block.is_some_and(|(on, _)| s.rq.retry_before_block(cur.pid, on, syscall_wake_seq(cpu))); '
    's.rq.wake(IO);',
    'if let Some(r) = lease::tick(regs) { return r; } if let Some(r) = rotate_to_rewound(regs) { return Some(r); }',
    'fn rotate_to_rewound(regs: &UserRegs) -> Option<(UserRegs, u64)> { '
    'if !lease::ENABLED.load(Ordering::Relaxed) { return None; } let mut g = cur_proc().try_lock()?; '
    'let proc = g.as_mut()?; let i = lease::waiting_rewound(proc)?; '
    '// Preserve dock -> SCHED order. A busy scheduler defers this rotation; '
    '// a waiting sibling must not bypass a cross-CPU kill on every tick. '
    'let mut s = SCHED.try_lock()?; rotate_or_kill(&mut s, hal::percpu::cpu_id(), proc, i, regs) }',
    'fn take_tick_kill(s: &mut Sched, cpu: usize) -> Option<bool> { '
    'let current = s.running.get(cpu)?.map(|entry| entry.0); '
    'Some(root_drain::take_tick_kill(s.doom.get_mut(cpu)?, current)) }',
    'if take_tick_kill(&mut s, cpu)? { // SIGKILL from another CPU: hal retires it via `user_fault_hook`. '
    'return Some((*regs, hal::syscall::PREEMPT_KILL_CURRENT)); }',
    'fn rotate_or_kill( s: &mut Sched, cpu: usize, proc: &mut ProcessContext, i: usize, regs: &UserRegs, '
    ') -> Option<(UserRegs, u64)> { if take_tick_kill(s, cpu)? { '
    'return Some((*regs, hal::syscall::PREEMPT_KILL_CURRENT)); } let pml4 = proc.task.pml4; '
    'swap_thread(proc, i, *regs).map(|r| (r, pml4)) }',
    'fn swap_thread(proc: &mut ProcessContext, i: usize, regs: UserRegs) -> Option<UserRegs> { '
    'let next = proc.runnable.remove(i)?; proc.runnable.push_back(SavedThread { owner_turn: false, tid: proc.active_tid,',
)
def rotates(text):
    return all(text.count(part) == 1 for part in turn_path)
if not rotates(s):
    raise SystemExit('review owner turn scheduling path')
for old, new in [('swap_thread(proc, i, *regs)', 'swap_thread(proc, 0, *regs)'),
                 ('try_resume_user(&regs, pml4, super::handle_syscall).is_err()', 'false'),
                 ('lease::left(cpu);', 'lease::left(0);'),
                 ('paging::switch_pml4(k);', 'paging::switch_pml4(pml4);'),
                 ('let k = hal::tlb::kernel_root();', 'lease::left(cpu); let k = hal::tlb::kernel_root();'),
                 ('exit_cpu(&mut s, hal::percpu::cpu_id(), &mut dead)', 'off_cpu(&mut s, &mut dead)'),
                 ('take_tick_kill(mark, Some(dead.pid))', 'take_tick_kill(mark, None)'),
                 ('!preempt && s.doom[cpu] == Some(pid)', 'false'),
                 ('!root_drain::preemptible(&s.doom, hal::percpu::cpu_id(), parent.pid)', 'false'),
                 ('hal::percpu::cpu_id(), parent.pid)', '0, parent.pid)'),
                 ('preempt && !root_drain::preemptible(&s.doom, cpu, cur.pid)', 'false'),
                 ('preemptible(&s.doom, cpu, cur.pid)', 'preemptible(&s.doom, 0, cur.pid)'),
                 ('if take_tick_kill(s, cpu)? {', 'if false {'),
                 ('s.doom.get_mut(cpu)?', 's.doom.get_mut(0)?'),
                 ('s.running.get(cpu)?.map(|entry| entry.0)', 's.running.get(0)?.map(|entry| entry.0)'),
                 ('let next = proc.runnable.remove(i)?;', 'let next = proc.runnable.pop_back()?;'),
                 ('owner_turn: false, tid: proc.active_tid,', 'owner_turn: true, tid: proc.active_tid,')]:
    if rotates(s.replace(old, new)):
        raise SystemExit('missed owner rotation mutation: ' + new)
print('Owner turn: rejected 17 scheduler mutations')
entry = Path('crates/hal/src/syscall.rs').read_text().split('    fn run_user(', 1)[1].split('\n    }', 1)[0]
def classified(body):
    before, call, after = body.partition('let status = go(e, gate);')
    return (bool(call) and body.count('go(') == 1 and before.count('return ') == 3
            and all(before.count(f'return Err(-{errno});') == 1 for errno in (1, 11, 12))
            and 'return ' not in after and 'Err(' not in after and after.split()[-2:] == ['Ok(status)', '}'])
if not classified(entry):
    raise SystemExit('review pre-entry refusal vs entered exit classification')
for old, new in [('Err(-1)', 'Ok(-1)'), ('Err(-11)', 'Ok(-11)'), ('Err(-12)', 'Ok(-12)'),
                 ('Ok(status)', 'Err(status)'), ('Ok(status)', 'if status < 0 { return Err(status); } Ok(status)')]:
    if classified(entry.replace(old, new)):
        raise SystemExit('missed entry classification mutation: ' + new)
print('Entry classification: rejected 5 mutations')
lease = ' '.join(Path('crates/kernel/src/linux_abi/tasks/lease.rs').read_text().split())
abi = ' '.join(Path('crates/kernel/src/linux_abi.rs').read_text().split())
admission = ('let session = match tasks::begin_session(&mut parent) { Ok(session) => session, '
             'Err(e) => { set_current_process(parent); return SyscallAction::Return(e); } }; '
             'let parent_pml4 = paging::active_pml4();')
if abi.count(admission) != 1 or s.count('ensure_session(proc, &mut s)?; Ok(ExecSession(()))') != 1:
    raise SystemExit('review exec admission and caller restoration')
restore = 'proc.active_tid = next.tid; proc.sig_blocked = next.sig_blocked; proc.thread_pending = next.sig_pending;'
if s.count(restore) != 2 or abi.count(restore) != 2:
    raise SystemExit('review saved signal restore sites')
for text, clause in (
    (abi, 'fn ready_signals(&self) -> u64 { (self.sig_pending | self.thread_pending) & !self.sig_blocked }'),
    (abi, 'fn take_pending_signal(&mut self, mask: u64) -> Option<u64> { '
          'crate::signal::take_pending(&mut self.thread_pending, &mut self.sig_pending, mask) }'),
    (abi, 'let Some((sig, bit)) = signal::next_delivery( proc.thread_pending, proc.sig_pending, proc.sig_blocked, '
          ') else { return; }; // Thread-directed instances are taken before the shared one. '
          'if proc.thread_pending & bit != 0 { proc.thread_pending &= !bit; } else { proc.sig_pending &= !bit; }'),
    (abi, 'leased: tasks::lease::Records,'),
    (abi, 'self.leased.clear_pending(bit);'),
    (abi, 'if let Some(cpu) = self.leased.post_pending(t, bit) { '
          '// Merged back at its next tick, then delivered. tasks::lease::recall(cpu); }'),
    (lease, 'use super::root_drain::edit_pending;'),
    (lease, 'pub(in crate::linux_abi) struct Records(Vec<(usize, SavedThread)>);'),
    (lease, 't.sig_blocked = new; IN_PLACE.fetch_add(1, Ordering::Relaxed);'),
):
    if text.count(clause) != 1:
        raise SystemExit('review saved signal edit: ' + clause)
# A private Vec prevents borrowing a mutable entry, but not replacing the
# entire Records field. Review every new reference outside the lease module.
import re
def record_refs(source):
    return re.findall(r'\.\s*leased\b(?!\s*:(?!:))(?:\s*\.\s*(\w+))?', source)
if record_refs(abi) != ['clear_pending', 'iter', 'iter', 'post_pending'] or record_refs(s) != ['len', 'is_empty']:
    raise SystemExit('review external lease record references')
for path in Path('crates/kernel/src/linux_abi').rglob('*.rs'):
    if path.as_posix() not in ('crates/kernel/src/linux_abi/tasks.rs', 'crates/kernel/src/linux_abi/tasks/lease.rs') and record_refs(path.read_text()):
        raise SystemExit('review external lease record reference: ' + str(path))
for owner in ('&mut old', 'cur'):
    if s.count(f'lease::discard_owner(&mut s, {owner});') != 1:
        raise SystemExit('review lease record teardown for ' + owner)
runq = ' '.join(Path('crates/kernel/src/runq.rs').read_text().split())
for fragment in (
    'fn note_handback(&mut self, pid: i64) { self.note_wake(Some(WaitOn::Handback(pid))); }',
    'self.ring .woken_since(|k| k == WaitOn::Handback(pid) || on.contains(&k), since)',
):
    if runq.count(fragment) != 1:
        raise SystemExit('review handback wake adapter: ' + fragment)
def confined(text):
    # Source drift guard, not a proof about Rust aliases or guard lowering.
    return all(text.count(fragment) == 1 for fragment in (
        'fn discard_owner(s: &mut Sched, owner: &mut ProcessContext) { discard(s, owner.task.pml4, owner.pid); owner.leased.0.clear(); }',
        'fn clear_pending(&mut self, bit: u64) { for e in self.0.iter_mut() { edit_pending(&mut e.1.sig_pending, bit, false); } }',
        'fn post_pending(&mut self, tid: u64, bit: u64) -> Option<usize> { let e = self.0.iter_mut().find(|e| e.1.tid == tid)?; '
        'edit_pending(&mut e.1.sig_pending, bit, true); Some(e.0) }',
        'fn mask_target(p: &mut ProcessContext, pid: i64, cpu: usize, tid: u64) -> Option<&mut SavedThread> { '
        'let i = super::root_drain::record_index(&p.leased, p.pid, pid, cpu, tid)?; Some(&mut p.leased.0.get_mut(i)?.1) }',
        'let pid = at(&LEASE, cpu).leased() as i64; let tid = at(&TID, cpu).load(Ordering::Relaxed); '
        'let Some(mut g) = crate::linux_abi::dock::current(at(&OWNER, cpu).load(Ordering::Relaxed)).try_lock() '
        'else { at(&MISS, 4).fetch_add(1 << 16, Ordering::Relaxed); return None; }; '
        'let p = g.as_mut()?; let pending = p.sig_pending; '
        'let t = mask_target(p, pid, cpu, tid)?; let old = t.sig_blocked; '
        'let Some(new) = super::root_drain::leased_mask( old, how, s, pending, t.sig_pending, '
        'crate::signal::UNBLOCKABLE, ) else { at(&MISS, 4).fetch_add(1 << 32, Ordering::Relaxed); '
        'return None; }; if oset != 0 { hal::uaccess::copy_to_user(oset, &old.to_le_bytes()).ok()?; } '
        't.sig_blocked = new; IN_PLACE.fetch_add(1, Ordering::Relaxed);',
        'let i = p .runnable .iter() .position(|t| !t.owner_turn);',
        'hal::privilege::checked_return_state(r.rcx, r.r11, r.rsp, r.fs_base)?;',
        'p.runnable.iter().position(|t| t.owner_turn)',
        'pub(super) fn refused_entry(cpu: usize) { merge_with(cpu, None, 0, true); }',
        'merge_with(cpu, Some(regs), 0, owner_turn)',
        'regs.rax = nr; merge(cpu, regs, true);',
        'merge(cpu, *regs, false);',
        'if !merge(cpu, *regs, true) {',
        'merge_with(cpu, None, crate::signal::sigbit(11), true)',
        'put_back(p, h.pid, h.cpu, h.tid, h.regs, h.sig, h.owner_turn);',
        'let image = Handback { cpu, serial, epoch, pid, tid, regs, sig, owner_turn, };',
        'move-only handback consumed by restore or discard. struct Handback {',
        'fn discard(s: &mut Sched, pml4: u64, pid: i64) { drop(reclaim(&s.life, &mut s.rq, pml4, pid)); }',
        "fn recall_into(s: &mut SpinLockGuard<'static, Sched>, p: &mut ProcessContext) { "
        'let Sched { life, rq, .. } = &mut **s; restore_owner(life, rq, p); }',
        "fn recall_parked(s: &mut SpinLockGuard<'static, Sched>, pid: i64) -> bool { "
        '// Hold the same parked entry throughout the wait. Reclaim has no '
        '// access to the parked map, so it cannot replace or remove the owner. '
        'let Sched { life, rq, parked, .. } = &mut **s; '
        'let Some(p) = parked.get_mut(&pid) else { return false; }; '
        'if p.proc.pid != pid { return false; } restore_owner(life, rq, &mut p.proc); true }',
        'fn reclaim(life: &RootLifetime, rq: &mut RunQueue, pml4: u64, pid: i64)',
        'for c in (0..NCPU).filter(|&c| *at(&mine, c)) { let t0 = now_ns(); let mut warned = false; '
        'while !at(&LEASE, c).settled(pml4) {',
        'at(&LEASE, c).finish(); if let Some(h) = at(&SLOT, c).lock().take() { '
        'if h.pid != pid || !retire_handback(life, rq, c, &h) { continue; } '
        'RECLAIMED.fetch_add(1, Ordering::Relaxed); out.push(h); } } out }',
        'fn retire_handback(life: &RootLifetime, rq: &mut RunQueue, cpu: usize, h: &Handback) -> bool { '
        'if h.cpu != cpu || !matches_claim(life, rq, h.serial, h.epoch, cpu, h.pid, h.tid) { return false; } '
        'rq.release_on(cpu, now_ns()); rq.remove((h.pid, h.tid)); true }',
        'matches_claim(&s.life, &s.rq, serial, epoch, cpu, pid, tid)',
        'at(&EPOCH, cpu).store(s.life.lease_epoch, Ordering::Relaxed); super::root_drain::append_record(&mut p.leased.0, cpu, t); '
        '// Publish before dropping SCHED so a drain cannot miss the claim. '
        'at(&TID, cpu).store(tid, Ordering::Relaxed); at(&LEASE, cpu).publish(pid as u64, pml4);',
        'fn put_back(p: &mut ProcessContext, pid: i64, cpu: usize, tid: u64, regs: Option<UserRegs>, sig: u64, owner_turn: bool) { '
        'let mut t = take_saved(&mut p.leased.0, p.pid, pid, cpu, tid) .expect("missing lease record"); '
        'apply_return(&mut t, regs, sig, owner_turn); p.runnable.push_back(t); }',
        'fn apply_return(t: &mut SavedThread, regs: Option<UserRegs>, sig: u64, owner_turn: bool) { '
        'if let Some(r) = regs { t.regs = r; } t.owner_turn = owner_turn; edit_pending(&mut t.sig_pending, sig, true); }',
        'fn take_saved( leased: &mut Vec<(usize, SavedThread)>, owner: i64, pid: i64, cpu: usize, tid: u64, '
        ') -> Option<SavedThread> { super::root_drain::take_record(leased, owner, pid, cpu, tid) }',
        'impl super::root_drain::Record for SavedThread { #[inline] fn saved_tid(&self) -> u64 { self.tid } }',
    )) and 'pub(super) fn reclaim(' not in text and 'pub(super) fn restore_owner(' not in text

freeze = ' '.join(Path('crates/kernel/src/linux_abi/tasks/live_snapshot.rs').read_text().split())
if freeze.count('if !lease::recall_parked(&mut s, pid) { return SyscallAction::Return(-EBUSY); }') != 1:
    raise SystemExit('review missing parked snapshot owner')
if not confined(lease):
    raise SystemExit('review scheduler handback confinement')
handback_mutants = (
    ('merge_with(cpu, None, 0, true);', 'merge_with(cpu, None, 0, false);'),
    ('record_index(&p.leased, p.pid, pid, cpu, tid)', 'record_index(&p.leased, pid, pid, cpu, tid)'),
    ('discard(s, owner.task.pml4, owner.pid);', ''),
    ('edit_pending(&mut e.1.sig_pending, bit, false);', 'e.1.tid = 0;'),
    ('edit_pending(&mut e.1.sig_pending, bit, true);', 'e.0 = 0;'),
    ('Some(&mut p.leased.0.get_mut(i)?.1)', 'Some(&mut p.leased.0.get_mut(0)?.1)'),
    ('let t = mask_target(p, pid, cpu, tid)?;', 'let t = mask_target(p, pid, cpu, 0)?;'),
    ('old, how, s, pending, t.sig_pending,', 'old, how, s, pending, pending,'),
    ('copy_to_user(oset, &old.to_le_bytes()).ok()?;', 'copy_to_user(oset, &new.to_le_bytes()).ok()?;'),
    ('t.sig_blocked = new;', 't.sig_pending = new;'),
    ('if p.proc.pid != pid', 'if false'),
    ('super::root_drain::append_record(&mut p.leased.0, cpu, t);', ''),
    ('super::root_drain::append_record(&mut p.leased.0, cpu, t);', 'super::root_drain::append_record(&mut p.leased.0, 0, t);'),
    ('.expect("missing lease record")', '.unwrap()'),
    ('take_saved(&mut p.leased.0, p.pid, pid', 'take_saved(&mut p.leased.0, pid, pid'),
    ('take_record(leased, owner, pid, cpu, tid)', 'take_record(leased, owner, pid, 0, tid)'),
    ('fn saved_tid(&self) -> u64 { self.tid }', 'fn saved_tid(&self) -> u64 { self.flags }'),
    ('edit_pending(&mut t.sig_pending, sig, true);', 't.sig_pending = sig;'),
    ('apply_return(&mut t, regs, sig, owner_turn);', 'apply_return(&mut t, None, sig, owner_turn);'),
    ('t.regs = r;', 't.regs.rax = r.rax;'),
    ('p.runnable.push_back(t);', 'p.runnable.push_front(t);'),
    ('if h.pid != pid ||', 'if false ||'),
    ('(0..NCPU).filter(|&c| *at(&mine, c))', '(0..NCPU).rev().filter(|&c| *at(&mine, c))'),
    ('out.push(h);', 'if c != 1 { out.push(h); }'),
    ('if h.cpu != cpu ||', 'if false ||'),
    ('matches_claim(life, rq, h.serial, h.epoch, cpu, h.pid, h.tid)', 'true'),
    ('r.rcx, r.r11, r.rsp, r.fs_base)?;', 'r.rcx, r.r11, r.rsp, 0)?;'),
    ('position(|t| !t.owner_turn)', 'position(|_| true)'),
    ('position(|t| t.owner_turn)', 'position(|_| true)'),
    ('t.owner_turn = owner_turn;', 't.owner_turn = false;'),
    ('merge(cpu, regs, true);', 'merge(cpu, regs, false);'),
    ('merge(cpu, *regs, false);', 'merge(cpu, *regs, true);'),
    ('if !merge(cpu, *regs, true)', 'if !merge(cpu, *regs, false)'),
    ('h.regs, h.sig, h.owner_turn);', 'h.regs, h.sig, false);'),
    ('tid, regs, sig, owner_turn, };', 'tid, regs, sig, owner_turn: false, };'),
    ('struct Handback {', '#[derive(Clone)] struct Handback {'),
    ('fn reclaim(', 'pub(super) fn reclaim('),
    ('restore_owner(life, rq, p);', 's.unlocked(|| restore_owner(life, rq, p));'),
    ('let Some(p) = parked.get_mut(&pid)', 's.unlocked(|| ()); let Some(p) = parked.get_mut(&pid)'),
)
for old, new in handback_mutants:
    if lease.count(old) != 1 or confined(lease.replace(old, new)):
        raise SystemExit('handback confinement mutant not rejected: ' + new)
print(f'Handback confinement: rejected {len(handback_mutants)} adapter mutations')
for clause, count in (
    ('if let Some(p) = s.parked.get_mut(&pid) { put_back(&mut p.proc, pid, cpu, tid, regs, sig, owner_turn); }', 1),
    ('super::root_drain::take_record(leased, owner, pid, cpu, tid)', 1),
    ('fn restore_owner(life: &RootLifetime, rq: &mut RunQueue, p: &mut ProcessContext) { for h in reclaim(life, rq, p.task.pml4, p.pid) { put_back(p, h.pid, h.cpu, h.tid, h.regs, h.sig, h.owner_turn); } }', 1),
    ('Destination::Retry => return false, }; let Some(target) = target else { return false }; put_back(target, pid, cpu, tid, regs, sig, owner_turn); if dest == Destination::Dock { s.rq.note_handback(pid); } finish_return(&mut s.rq, cpu, pid, tid, dest == Destination::Parked, now_ns());', 1),
    ('finish_return(&mut s.rq, cpu, pid, tid, parked, now_ns());', 1),
    ('rq.release_on(cpu, now); rq.remove((pid, tid)); if parked && rq.is_blocked((pid, 0)) { rq.enqueue((pid, 0)); }', 1),
    ('match scan_owner(&s, c) { Some(pid) => (pid, s.life.lease_epoch),', 1),
    ('let domain = admitting_domain(s)?; if !super::root_drain::scan_valid(s.life.lease_epoch, epoch, scan_owner(s, cpu), pid) { return None; } Some(domain)', 1),
    ('let mut s = SCHED.lock(); let gate = s.life.ap_gate()?; let domain = revalidate(&s, c, epoch, pid)?; // SCHED excludes concurrent publication and reclaim. A busy SLOT // is a retry, never a reason to wait or consume a runnable thread. let lease = LEASE.get(cpu)?; let occupied = SLOT.get(cpu)?.try_lock()?.is_some(); if !super::root_drain::available( cpu, NCPU, lease.leased(), lease.held.load(Ordering::Acquire), lease.want.load(Ordering::Acquire), occupied, ) { return None; } // The dock and SCHED stay locked through insertion. Check both // projections before consuming a serial or removing the runnable. // A refused resume never traps back to merge the lease. Leave // invalid images on the owner queue before publishing any claim. let thread = p.runnable.get(i)?; let r = &thread.regs; hal::privilege::checked_return_state(r.rcx, r.r11, r.rsp, r.fs_base)?; let candidate = thread.tid; if !super::root_drain::can_lend(&p.leased, cpu, candidate) { return None; } static NEXT: AtomicU64 = AtomicU64::new(1); let serial = reserve(&NEXT)?; let t = p.runnable.remove(i)?; at(&ASSIGN, cpu).store(serial, Ordering::Relaxed);', 1),
    ('let active = life.lease_epoch; let current = rq.current_on(cpu); let assigned = at(&ASSIGN, cpu).load(Ordering::Relaxed); let fresh = verdict(assigned, serial, current, pid, tid); let allowed = verdict(active, epoch, current, pid, tid); if let Some((owner, thread)) = current { let (root, assignment) = paired_words(active, epoch, assigned, serial, owner, pid, thread, tid); hal::form_handback::check_pair(root, allowed, assignment, fresh); } allowed && fresh', 1),
    ('let serial = at(&ASSIGN, cpu).load(Ordering::Relaxed);', 1),
    ('let image = Handback { cpu, serial, epoch, pid, tid, regs, sig, owner_turn, };', 1),
    ('let accepted = super::root_drain::deposit_once(&mut *at(&SLOT, cpu).lock(), image); assert!(accepted, "occupied lease handback slot");', 1),
    ('at(&SLOT,', 3),
    ('next.fetch_update( Ordering::Relaxed, Ordering::Relaxed, super::root_drain::next_serial, ) .ok()', 1),
    ('if !owns_completion(&s, serial, epoch, cpu, pid, tid) {', 2),
    ('if h.cpu != cpu || !matches_claim(life, rq, h.serial, h.epoch, cpu, h.pid, h.tid) { return false; } rq.release_on(cpu, now_ns()); rq.remove((h.pid, h.tid));', 1),
):
    if lease.count(clause) != count:
        raise SystemExit('review lease ownership adapter: ' + clause)
if lease.count('_merge_guard') != 1 or lease.count('MERGING') != 2:
    raise SystemExit('review merge guard lifetime')
handshake = ' '.join(Path('crates/kernel/src/lease_handshake.rs').read_text().split())
spin = ' '.join(Path('crates/hal/src/spinlock.rs').read_text().split())
window = ' '.join(' '.join(line.split('//', 1)[0] for line in
    Path('crates/hal/src/spinlock.rs').read_text().splitlines()).split())
reacquire = ("impl<T> Drop for Reacquire<'_, T> { fn drop(&mut self) { "
             "core::mem::forget(self.0.lock()); } } let _reacquire = Reacquire(self.lock); "
             "self.lock.locked.store(RELEASE_VALUE, Ordering::Release); f() }")
if window.count(reacquire) != 1:
    raise SystemExit('review unlocked guard release and reacquisition')
for before, after in [('core::mem::forget(self.0.lock())', 'drop(self.0.lock())'),
                      ('let _reacquire =', 'let _ =')]:
    if reacquire in window.replace(before, after):
        raise SystemExit('guard window mutant survived: ' + after)
for text, clause in (
    (spin, 'self.locked .compare_exchange( ACQUIRE_EXPECT, ACQUIRE_NEW, Ordering::Acquire, Ordering::Relaxed, ) .ok() .map(|_| SpinLockGuard { lock: self, borrow: PhantomData, })'),
    (spin, 'locked: AtomicBool::new(INIT_VALUE),'),
    (spin, 'while self .locked .compare_exchange_weak( ACQUIRE_EXPECT, ACQUIRE_NEW, Ordering::Acquire, Ordering::Relaxed, ) .is_err()'),
    (spin, "impl<T> Drop for SpinLockGuard<'_, T> { fn drop(&mut self) { self.lock.locked.store(RELEASE_VALUE, Ordering::Release); } }"),
    (lease, 'static SLOT: [SpinLock<Option<Handback>>; NCPU] = [const { SpinLock::new(None) }; NCPU];'),
    (handshake, 'Plan::Deposit => { deposit(); self.pid.store(0, Ordering::Release); Merge::Slot'),
    (handshake, 'pub fn left(&self) { self.held.store(0, Ordering::Release); }'),
    (handshake, 'is_settled(self.held.load(Ordering::Acquire), pml4)'),
    (lease, 'LEASE.get(cpu).is_some_and(|lease| lease.leased() != 0)'),
    (lease, 'if let Some(flag) = RECALL.get(cpu) { flag.store(true, Ordering::Release); }'),
    (lease, 'pub(crate) fn fault(regs: &UserRegs) -> bool { let cpu = hal::percpu::cpu_id(); // Only the owner can resolve this fault; do not lend the image again. if !merge(cpu, *regs, true) { return false; } MERGED_FAULT.fetch_add(1, Ordering::Relaxed); at(&MERGED_IN_TRAP, cpu).store(true, Ordering::Release); true }'),
    (lease, 'flags.get(cpu).is_some_and(|flag| flag.swap(false, Ordering::AcqRel))'),
    (lease, 'if consume_trap_merge(&MERGED_IN_TRAP, cpu) { return true; }'),
    (lease, 'pub(super) fn left(cpu: usize) { let Some(lease) = LEASE.get(cpu) else { return }; '
            'assert!(try_depart(lease, hal::tlb::kernel_root, hal::paging::active_pml4), "unsafe lease departure"); }'),
    (lease, 'fn try_depart(lease: &Lease, kernel: impl FnOnce() -> u64, current: impl FnOnce() -> u64) -> bool { '
            'let held = lease.held.load(Ordering::Acquire); let kernel = kernel(); let current = current(); '
            'if !super::root_drain::departed(lease.leased(), held, kernel, current) { return false; } lease.left(); true }'),
    (lease, 'at(&LEASE, c).finish(); if let Some(h) = at(&SLOT, c).lock().take() {'),
    (handshake, 'self.held.store(pml4, Ordering::Release); self.pid.store(pid, Ordering::Release);'),
    (handshake, 'pub fn leased(&self) -> u64 { self.pid.load(Ordering::Acquire) }'),
    (lease, 'at(&TID, cpu).store(tid, Ordering::Relaxed); at(&LEASE, cpu).publish(pid as u64, pml4);'),
    (lease, 'let Some((lease, merging)) = LEASE.get(cpu).zip(MERGING.get(cpu)) else { return false; }; if lease.leased() == 0 { return false; } let _merge_guard = merging.try_lock().expect("nested AP lease handback"); let pid = lease.leased() as i64; if pid == 0 { return false; } let serial = at(&ASSIGN, cpu).load(Ordering::Relaxed); let epoch = at(&EPOCH, cpu).load(Ordering::Relaxed); let tid = at(&TID, cpu).load(Ordering::Relaxed);'),
):
    if text.count(clause) != 1:
        raise SystemExit('review same-AP publication adapter: ' + clause)
PY
scripts/verify-verus.sh --roots crates/kernel/verus/{root_drain,lease_step,cpu_acct,wake_ring}.rs crates/hal/verus/{spinlock_plan,tlb_ack,tlb_retire}.rs
cd proofs/lean
export PATH="$PATH:$HOME/.elan/bin"
signals=RkProofs/LeaseSignals.lean
{ cat "$signals"; printf '\n#print axioms RkProofs.LeaseSignals.%s\n' finish_bits preserves commit_safe delivery_after_commit delivery_after_dual_history; } | lean -DwarningAsError=true --stdin
for change in 's/history false || fault.getLsbD i/history false || false/' 's/!t.blocked.getLsbD i/true/'; do
    if out=$(sed "$change" "$signals" | lean --stdin 2>&1); then
        echo "delivery mutant survived: $change" >&2; exit 1
    fi
    grep -Fq 'error: `grind` failed' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lease delivery: rejected $change"
done
for change in 's/proposal \&\&\& ~~~forced/proposal \&\&\& forced/' 's/if process \&\&\& ~~~next/if process \&\&\& next/'; do
    if out=$(sed "$change" "$signals" | lean --stdin 2>&1); then
        echo "lease mask mutant survived: $change" >&2; exit 1
    fi
    grep -Eq 'error: (unsolved goals|Tactic `rewrite` failed)'  <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lease mask: rejected $change"
done
for change in 's/!latest (blockedWrite i) threadHistory (t.blocked.getLsbD i)/!t.blocked.getLsbD i/' 's/live.pending ||| fault/fault/' 's/s.pending \&\&\& ~~~m/s.pending \&\&\& m/' 's/blocked := m/pending := m/'; do
    if out=$(sed "$change" "$signals" | lean --stdin 2>&1); then
        echo "lease signal mutant survived: $change" >&2; exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lease signals: rejected $change"
done
turn=RkProofs/LeaseOwnerTurn.lean
audit=$({ cat "$turn"; printf '\n#print axioms LeaseOwnerTurn.%s\n' ap_step owner_step append_fifo owner_after_append serve_prefix; } | lean -DwarningAsError=true --stdin)
for theorem in ap_step owner_step owner_after_append serve_prefix; do
    grep -Fx "'LeaseOwnerTurn.$theorem' depends on axioms: [propext, Quot.sound]" <<<"$audit"
done
grep -Fx "'LeaseOwnerTurn.append_fifo' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/q.eraseP eligible/q.tail.eraseP eligible/' "$turn" | lean --stdin 2>&1); then
    echo 'owner turn eviction survived' >&2; exit 1
fi
grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Owner turn: rejected queue eviction'
for change in 's/dispatched (q ++ batch)/dispatched (batch ++ q)/' \
              's/| _ :: es => opportunities es$/| _ :: es => opportunities es + 1/'; do
    if out=$(sed "$change" "$turn" | lean --stdin 2>&1); then
        echo "owner dispatch mutation survived: $change" >&2; exit 1
    fi
    grep -Eq 'error: (Tactic `apply` failed|Application type mismatch)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Owner turn: rejected $change"
done
remove=RkProofs/LeaseRemove.lean
{ cat "$remove"; printf '\n#print axioms LeaseRemove.%s\n' preserves_other removes_unique restorable drain_effect drain_iff drain_partition drain_empty_iff; } | lean -DwarningAsError=true --stdin
for change in 's/pre ++ last :: rest.reverse/pre ++ last :: last :: rest.reverse/' \
              's/then .free else c j/then .running else c j/' \
              's/Drain c xs \[\] c xs/Drain c xs [] (fun _ => .free) xs/' \
              's/(xs ++ \[i\])/xs/' \
              's/Reach (change c i .captured) xs/Reach (change c i .free) xs/' \
              's/Reach (change c i .free) (swapRemove/Reach (change c i .running) (swapRemove/'; do
    if out=$(sed "$change" "$remove" | lean --stdin 2>&1); then
        echo "lease history mutant survived: $change" >&2; exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lease history: rejected $change"
done
timing=RkProofs/ExclusiveTime.lean
lean -DwarningAsError=true "$timing"
for change in 's/elapsed - charged/elapsed/' 's/s cpu + 18446744073709551616 - saved/s cpu - saved/' 's/else s i/else 0/'; do
    if out=$(sed "$change" "$timing" | lean --stdin 2>&1); then
        echo "exclusive timing mutant survived: $change" >&2
        exit 1
    fi
    grep -Eq 'error: (omega could not prove|unsolved goals)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Exclusive timing: rejected $change"
done
cpu=RkProofs/RootCpu.lean
lean -DwarningAsError=true "$cpu"
for change in 's/| .reset => none/| .reset => s/' 's/e.2 else s r/e.2 else none/'; do
    if out=$(sed "$change" "$cpu" | lean --stdin 2>&1); then
        echo "root CPU mutant survived: $change" >&2
        exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Root CPU: rejected $change"
done
migration=RkProofs/LeaseMigration.lean
lean -DwarningAsError=true "$migration"
if out=$(sed 's/^    else s$/    else { s with pending := none }/' "$migration" | lean --stdin 2>&1); then
    echo 'drop on migrated dock survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Lease migration: rejected drop on miss'
model=RkProofs/RootDrain.lean
audit=$({ cat "$model"; printf '\n#print axioms RootDrain.%s\n' scan_issued scan_stale; } | lean -DwarningAsError=true --stdin)
grep -Fx "'RootDrain.scan_issued' depends on axioms: [propext]" <<<"$audit"
grep -Fx "'RootDrain.scan_stale' depends on axioms: [propext, Quot.sound]" <<<"$audit"
if out=$(sed 's/observed < cap/observed ≤ cap/' "$model" | lean --stdin 2>&1); then
    echo 'exhausted dock epoch survived' >&2; exit 1
fi
grep -Fq '⊢ active < cap' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Root drain: rejected exhausted dock epoch'
if out=$(sed 's/epoch < cap ∧/epoch ≤ cap ∧/' "$model" | lean --stdin 2>&1); then
    echo 'exhausted ticket survived' >&2
    exit 1
fi
grep -Fq '⊢ epoch < cap' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Root drain: rejected exhausted ticket'
if out=$(sed 's/then n + 1 else n/then n else n/' "$model" | lean --stdin 2>&1); then
    echo 'reissued epoch survived' >&2
    exit 1
fi
grep -q 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Root drain: rejected epoch reuse'
lake build RkProofs.LeaseSignalSpin
spin=RkProofs/LeaseSignalSpin.lean
axioms=$({ cat "$spin"; printf '\n#print axioms LeaseSignalSpin.%s\n' visible buffered_post peer_retry; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'LeaseSignalSpin.visible' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$axioms"
grep -Fx "'LeaseSignalSpin.buffered_post' depends on axioms: [propext, Quot.sound]" <<<"$axioms"
grep -Fx "'LeaseSignalSpin.peer_retry' depends on axioms: [propext, Quot.sound]" <<<"$axioms"
while IFS=':' read -r mutation signature; do
    if out=$(sed "$mutation" "$spin" | lake env lean --stdin 2>&1); then
        echo "Form signal mutant survived: $mutation" >&2; exit 1
    fi
    grep -Fq "$signature" <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form signals: rejected $mutation"
done <<'SIGNAL_SPIN'
s/(ps ++ a)/(ps ++ b)/:unsolved goals
s/load t i/load t 0/:Tactic `rewrite` failed
s/p.2.pending ||| fault/p.2.pending ||| p.1.pending/:unsolved goals
s/sample (load issued 0)/sample (issued.hw.mem Y)/:Tactic `decide` proved that the proposition
s/observed.hw.ths\[1\].regs 3/observed.hw.ths[1].regs 2/:Tactic `decide` proved that the proposition
s/upd lost.hw.mem Y 1/upd lost.hw.mem X 0/:Type mismatch
SIGNAL_SPIN
lake build RkProofs.LeaseClaimSpin RkProofs.LeaseRecordSpin RkProofs.LeaseReentry RkProofs.LeaseSplit RkProofs.LeaseRemote RkProofs.HandbackNative RkProofs.FormMigration RkProofs.FormRecall
claim=RkProofs/LeaseClaimSpin.lean
audit=$({ cat "$claim"; printf '\n#print axioms LeaseClaimSpin.%s\n' visible visible_batch batch_serial batch_effect batch_coverage; } |
    lake env lean -DwarningAsError=true --stdin)
for theorem in visible visible_batch batch_serial batch_effect batch_coverage; do
    grep -Fx "'LeaseClaimSpin.$theorem' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
done
while IFS='|' read -r mutation signature; do
    if out=$(sed "$mutation" "$claim" | lake env lean --stdin 2>&1); then
        echo "Form claim mutant survived: $mutation" >&2; exit 1
    fi
    grep -Fq "$signature" <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form claim: rejected $mutation"
done <<'CLAIMS'
s/tags ++ decode (load u i)/tags ++ tags ++ decode (load u i)/|(tags ++ tags)
s/c j ≠ .free → j ∈ tags/c j = .captured → j ∈ tags/|drain_empty_iff history drain
s/(decode (load t i)).Perm/(decode (load t 0)).Perm/|(decode (readB (buf t.hw 0) t.hw.mem Y)).Perm
s/→ decode (load f i) = pre ++ tag/→ decode (load f 0) = pre ++ tag/|decode (readB (buf f.hw 0) f.hw.mem Y) = pre ++ tag :: post
s/decode v = swapRemove pre post/decode v = pre ++ post/|Drain (change c tag Phase.free) (pre ++ post)
s/(change c tag .free) tags u d/(change c tag .running) tags u d/|Drain (change c tag Phase.running)
s/batch.Nodup ∧ ∀ tag/True ∧ ∀ tag/|drain_iff history batch
s/c tag = .captured := by/c tag = .running := by/|drain_iff history batch
s/(change c tag .captured)/(change c tag .free)/|Reach.capture ih.right live
s/(xs ++ \[i\])/xs/|Reach.lend current free
s/(decode (load t i))/(decode (load t 0))/|Edit c (decode (readB (buf t.hw 0)
CLAIMS
lake build RkProofs.SysVDisp8 RkProofs.PairedRestore >/dev/null
args_audit=$({ cat RkProofs/HandbackArgs.lean; echo '#print axioms HandbackArgs.decodedRegisters'; echo '#print axioms HandbackArgs.inputRegs'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'HandbackArgs.decodedRegisters' depends on axioms: [propext]" <<<"$args_audit"
grep -Fx "'HandbackArgs.inputRegs' depends on axioms: [propext, Quot.sound]" <<<"$args_audit"
if out=$(sed 's/0x4f, 0x28/0x4f, 0x29/' RkProofs/SysVDisp8.lean | lake env lean --stdin 2>&1); then
    echo 'wrong final register displacement survived' >&2; exit 1
fi
grep -iq 'decide.*proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form decoder rejected incorrect final displacement'
lake build RkProofs.HandbackArgs >/dev/null
native_audit=$({ cat RkProofs/ArrayNative.lean; echo '#print axioms ArrayNative.decision'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'ArrayNative.decision' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$native_audit"
if out=$(sed 's/t.r 7 + 40/t.r 7 + 32/' RkProofs/ArrayNative.lean | lake env lean --stdin 2>&1); then
    echo 'wrong native reply TID survived' >&2; exit 1
fi
grep -Fq 'Application type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form array decision rejected owner TID substituted for reply TID'
if out=$(sed 's/t.r RSP + 8 ≤ addr/t.r RSP ≤ addr + 8/' RkProofs/ArrayNative.lean | lake env lean --stdin 2>&1); then
    echo 'wrapper save slot counted as caller memory' >&2; exit 1
fi
grep -Fq 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form stack rejected overlap with wrapper saves'
lake build RkProofs.StackMov RkProofs.ArrayNative >/dev/null
lean -DwarningAsError=true RkProofs/StackMov.lean
caller=$({ cat RkProofs/CallerStack.lean; for t in verdict bounds shared; do echo "#print axioms CallerStack.$t"; done; } | lake env lean -DwarningAsError=true --stdin)
for t in verdict bounds; do
    grep -Fx "'CallerStack.$t' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$caller"
done
grep -Fx "'CallerStack.shared' depends on axioms: [propext, Quot.sound]" <<<"$caller"
if out=$(sed 's/0x24, 0x98/0x24, 0x90/' RkProofs/StackMov.lean | lean --stdin 2>&1); then
    echo 'colliding assignment TID stores survived' >&2; exit 1
fi
grep -iq 'decide.*proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form caller rejected colliding assignment TID stores'
lake build RkProofs.CallerStack >/dev/null
python3 - <<'PY_ALIAS'
import re
from pathlib import Path
hal = Path('../../crates/hal/src/phys.rs').read_text()
model = Path('RkProofs/StackAlias.lean').read_text()
for key, name in [('DIRECT_MAP_BASE', 'high'), ('KERNEL_SCRATCH_BASE', 'scratch')]:
    actual = re.findall(rf'^pub const {key}: u64 = (0x[0-9a-f_]+);$', hal, re.M)
    expected = re.findall(rf'^def {name} : Nat := (0x[0-9a-f]+)$', model, re.M)
    if len(actual) != 1 or len(expected) != 1 or int(actual[0], 16) != int(expected[0], 16):
        raise SystemExit('Form stack projection drift: ' + key)
PY_ALIAS
alias_audit=$({ cat RkProofs/StackAlias.lean; for t in project physical; do echo "#print axioms StackAlias.$t"; done; } | lake env lean -DwarningAsError=true --stdin)
for t in project physical; do
    grep -Fx "'StackAlias.$t' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$alias_audit"
done
if out=$(sed 's/high - X86.KBASE + pa/high - X86.KBASE + pa + 8/' RkProofs/StackAlias.lean | lake env lean --stdin 2>&1); then
    echo 'shifted stack projection survived' >&2; exit 1
fi
grep -Fq 'omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form stack rejected shifted physical projection'
lake build RkProofs.StackAlias >/dev/null
walk_audit=$({ cat RkProofs/StackWalk.lean; echo '#print axioms StackAlias.arrayRead'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.arrayRead' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$walk_audit"
for change in 's/0x11003/0x11007/' 's/0x11003/0x11001/' 's/l.frame + va % 4096/l.frame/'; do
    if out=$(sed "$change" RkProofs/StackWalk.lean | lake env lean --stdin 2>&1); then
        echo "unsafe stack walk survived: $change" >&2; exit 1
    fi
    grep -Fq 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form stack walk rejected $change"
done
lake build RkProofs.StackWalk RkProofs.PagedAlias >/dev/null
lake env lean -DwarningAsError=true RkProofs/PagedAlias.lean
cache_audit=$({ cat RkProofs/StackInvalidate.lean; echo '#print axioms StackAlias.afterPair'; echo '#print axioms StackAlias.splitPage'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.afterPair' depends on axioms: [propext, Quot.sound]" <<<"$cache_audit"
grep -Fx "'StackAlias.splitPage' depends on axioms: [propext]" <<<"$cache_audit"
if out=$(sed 's/invalidate (invalidate stale 0) 1/invalidate (invalidate stale 0) 0/' RkProofs/StackInvalidate.lean | lake env lean --stdin 2>&1); then
    echo 'repeated first-page invalidation survived' >&2; exit 1
fi
grep -iq 'decide.*proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form cache rejected skipped second stack page'
lake build RkProofs.StackInvalidate >/dev/null
# Source drift alarms, not proof that every CPU has acknowledged the flush.
grep -Fxq '            InvpcidAll => invpcid(2, 0, 0),' ../../crates/hal/src/tlb.rs
grep -Fxq '        exec(super::plan_all(caps()));' ../../crates/hal/src/tlb.rs
grep -Fxq '        assert!(crate::tlb::flush_all_cpus(), "stack guard TLB shootdown");' ../../crates/hal/src/paging.rs
flush_audit=$({ cat RkProofs/StackFlush.lean; for t in guardFault stackAccess; do echo "#print axioms StackAlias.$t"; done; } | lake env lean -DwarningAsError=true --stdin)
for t in guardFault stackAccess; do
    grep -Fx "'StackAlias.$t' depends on axioms: [propext, Quot.sound]" <<<"$flush_audit"
done
if out=$(sed 's/invpcid 2/invpcid 3/' RkProofs/StackFlush.lean | lake env lean --stdin 2>&1); then
    echo 'global stack translations retained' >&2; exit 1
fi
grep -Fq 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form stack flush rejected non-global-only invalidation'
lake build RkProofs.StackFlush >/dev/null
fleet=$({ cat RkProofs/StackSuffix.lean; echo '#print axioms StackAlias.afterAllSuffix'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.afterAllSuffix' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$fleet"
if out=$(sed 's/if i = cpu then flush/if i ≠ cpu then flush/' RkProofs/StackSuffix.lean | lake env lean --stdin 2>&1); then
    echo 'flushing only peer CPUs survived' >&2; exit 1
fi
grep -Fq 'not definitionally equal' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form fleet rejected wrong-CPU flush'
lake build RkProofs.StackEncoding >/dev/null
refill=$({ cat RkProofs/StackRefill.lean; echo '#print axioms StackAlias.cachedStack'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.cachedStack' depends on axioms: [propext, Quot.sound]" <<<"$refill"
if out=$(sed 's/tlb := r.2.1/tlb := s.tlb/' RkProofs/StackRefill.lean | lake env lean --stdin 2>&1); then
    echo 'discarded TLB fill survived' >&2; exit 1
fi
grep -Fq 'not definitionally equal' <<<"$out" || { echo "$out" >&2; exit 1; }
if out=$(sed 's/diff : vpn va ≠ vpn other/diff : va ≠ other/' RkProofs/StackRefill.lean | lake env lean --stdin 2>&1); then
    echo 'same-page peer fill survived' >&2; exit 1
fi
grep -Fq 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form rejected discarded fill and byte-only separation'
lake build RkProofs.StackRefill >/dev/null
pub=RkProofs/StackPublish.lean
audit=$({ cat "$pub"; echo '#print axioms StackAlias.Publish.fresh'; echo '#print axioms StackAlias.Publish.staleAfterPeer'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.Publish.fresh' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'StackAlias.Publish.staleAfterPeer' depends on axioms: [propext]" <<<"$audit"
for m in 's/then true else b/then b else true/' 's/| .publish _ _ => false/| .publish _ _ => b/' 's/\.invalidate 1]/.invalidate 0]/'; do
    if out=$(sed "$m" "$pub" | lake env lean --stdin 2>&1); then
        echo "publication mutant survived: $m" >&2; exit 1
    fi
    grep -Fq 'Tactic `decide` proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form publication rejected $m"
done
lake build RkProofs.StackPublish >/dev/null
ack=RkProofs/StackAck.lean
audit=$({ cat "$ack"; echo '#print axioms StackAlias.Publish.ackFresh'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.Publish.ackFresh' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
for m in 's/some (.invalidate c)/some (.invalidate 0)/' 's/| .silent => none/| .silent => some (.invalidate 0)/'; do
    if out=$(sed "$m" "$ack" | lake env lean --stdin 2>&1); then
        echo "ACK projection mutant survived: $m" >&2; exit 1
    fi
    grep -Fq 'Tactic `decide` proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form ACK projection rejected $m"
done
lake build RkProofs.StackAck RkProofs.DelayedFill RkProofs.WalkEpoch >/dev/null
late=RkProofs/StackDelayed.lean
audit=$({ cat "$late"; echo '#print axioms StackAlias.Publish.ackCancels'; echo '#print axioms StackAlias.Publish.lateGlobal'; echo '#print axioms DelayedFill.issued'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.Publish.ackCancels' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'StackAlias.Publish.lateGlobal' depends on axioms: [propext]" <<<"$audit"
grep -Fx "'DelayedFill.issued' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for pair in 'WalkEpoch:s/s i + 1/s i + 0/' 'DelayedFill:s/now = p.epoch/now ≠ p.epoch/' 'StackDelayed:s/complete removed 1 p/complete removed 0 p/'; do
    if out=$(sed "${pair#*:}" "RkProofs/${pair%%:*}.lean" | lake env lean --stdin 2>&1); then
        echo "delayed fill mutant survived: $pair" >&2; exit 1
    fi
    grep -Eq 'unsolved goals|Tactic `decide` proved' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form delayed fill rejected $pair"
done
lake build RkProofs.SplitWalk >/dev/null
race=RkProofs/StackRace.lean
audit=$({ cat "$race"; for t in SplitWalk.consistent StackAlias.splitStack StackAlias.detachedChild StackAlias.detachedNotConsistent; do echo "#print axioms $t"; done; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'SplitWalk.consistent' depends on axioms: [propext]" <<<"$audit"
grep -Fx "'StackAlias.splitStack' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'StackAlias.detachedChild' does not depend on any axioms" <<<"$audit"
grep -Fx "'StackAlias.detachedNotConsistent' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/(w && wBit e)/(w || wBit e)/' RkProofs/SplitWalk.lean | lake env lean --stdin 2>&1); then
    echo 'split walk permission widening survived' >&2; exit 1
fi
grep -Fq 'Application type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
if out=$(sed 's/if n = 2 then reuse/if n = 3 then reuse/' "$race" | lake env lean --stdin 2>&1); then
    echo 'premature table reuse survived' >&2; exit 1
fi
grep -Fq 'Tactic `decide` proved' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form rejected permission widening and wrong reuse interval'
lake build RkProofs.WalkDrain >/dev/null
table=RkProofs/TableDrain.lean
audit=$({ cat "$table"; echo '#print axioms StackAlias.Publish.batchQuiescent'; echo '#print axioms StackAlias.Publish.exposureCases'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.Publish.batchQuiescent' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'StackAlias.Publish.exposureCases' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/| .full => ⟨0, false⟩/| .full => ⟨s.pending, false⟩/' RkProofs/WalkDrain.lean | lake env lean --stdin 2>&1); then
    echo 'pending walks survived full invalidation' >&2; exit 1
fi
grep -Fq 'Application type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
if out=$(sed 's/if cpu = c then/if cpu ≠ c then/' "$table" | lake env lean --stdin 2>&1); then
    echo 'wrong CPU drained' >&2; exit 1
fi
grep -Fq 'Tactic `decide` proved' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form rejected surviving pending walks and wrong-CPU drain'
lake build RkProofs.TableDrain >/dev/null
cow_guard=RkProofs/CowGuard.lean
audit=$({ cat "$cow_guard"; echo '#print axioms CowGuard.retained'; echo '#print axioms CowGuard.replaced'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'CowGuard.retained' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'CowGuard.replaced' depends on axioms: [propext]" <<<"$audit"
for m in 's/then 1 else 0/then 0 else 0/' 's/reg s.hw 0 5 = 1/reg s.hw 0 5 = 0/'; do
    if out=$(sed "$m" "$cow_guard" | lake env lean --stdin 2>&1); then
        echo "CoW guard mutant survived: $m" >&2; exit 1
    fi
    grep -Eq 'unsolved goals|type mismatch|Type mismatch|rfl.*failed' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form CoW guard rejected $m"
done
recovery=RkProofs/TlbRecovery.lean
audit=$({ cat "$recovery"; echo '#print axioms TlbRecovery.dirty_persists'; echo '#print axioms TlbRecovery.fresh_recovery_clears'; echo '#print axioms TlbRecovery.copy_requires_recovery'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'TlbRecovery.copy_requires_recovery' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
for theorem in dirty_persists fresh_recovery_clears; do
    grep -Fx "'TlbRecovery.$theorem' depends on axioms: [propext]" <<<"$audit"
done
for m in 's/ack \&\& !flagged s/ack/' 's/ack \&\& !flagged s/!flagged s/' 's/if let .recovering := s then .clean else s/.clean/' \
    's/| .fail => .dirty/| .fail => s/' \
    's/| .commit true true =>/| .commit _ true =>/' \
    's/| .commit true true =>/| .commit true _ =>/'; do
    if out=$(sed "$m" "$recovery" | lake env lean --stdin 2>&1); then
        echo "TLB recovery mutant survived: $m" >&2; exit 1
    fi
    grep -Eq 'unsolved goals|type mismatch|rfl.*failed' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "TLB recovery rejected $m"
done
coverage=RkProofs/TableCoverage.lean
audit=$({ cat "$coverage"; echo '#print axioms StackAlias.Publish.Enrollment.reuse'; echo '#print axioms StackAlias.Publish.Enrollment.reuseFromAdmission'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'StackAlias.Publish.Enrollment.reuse' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'StackAlias.Publish.Enrollment.reuseFromAdmission' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
for m in 's/max s.bound (i+1)/(i+1)/' 's/then true else s.live j/then true else false/' \
    's/⟨0,false⟩/⟨0,true⟩/' 's/step beforeJoin (.extend c)/step beforeJoin (.extend 0)/' \
    's/ (.online c)))/ (.online 0)))/'; do
    if out=$(sed "$m" "$coverage" | lake env lean --stdin 2>&1); then
        echo "enrollment mutant survived: $m" >&2; exit 1
    fi
    grep -Eq 'Application type mismatch|unsolved goals|change.*tactic failed' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form enrollment rejected $m"
done
paired=RkProofs/PairedRestore.lean
paired_audit=$({ cat "$paired"; echo '#print axioms LeaseMigration.pairedRestore'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'LeaseMigration.pairedRestore' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$paired_audit"
for change in 's/if target = reply/if reply = reply/' 's/serial.regs 3 = life.regs 3/serial.regs 3 = serial.regs 3/'; do
    if out=$(sed "$change" "$paired" | lake env lean --stdin 2>&1); then
        echo "paired restore mutation survived: $change" >&2; exit 1
    fi
    grep -Fq 'error: omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Form paired restore rejected: $change"
done
audit=$(lake env lean --stdin <<'LEAN'
import RkProofs.LeaseRecordSpin
import RkProofs.LeaseReentry
import RkProofs.LeaseSplit
import RkProofs.LeaseRemote
import RkProofs.HandbackNative
import RkProofs.FormMigration
import RkProofs.FormRecall
#print axioms FormLang.Experiments.LeaseRecall.nativeRecall
#print axioms LeaseTso.Remote.delayedTake
#print axioms RkProofs.LeaseSlot.first_success_until_take
#print axioms RkProofs.LeaseCycle.guardedDeposit
#print axioms RkProofs.LeaseSplit.beforeDeposit
#print axioms RkProofs.LeaseSplit.pendingPid
#print axioms RkProofs.LeaseSplit.window_balance
#print axioms RkProofs.LeaseSplit.window_settled
#print axioms RkProofs.LeaseSplit.three_changes
#print axioms RkProofs.LeaseSplit.all_settled
#print axioms RkProofs.LeaseSplit.tight
#print axioms RkProofs.LeaseSplit.starved
#print axioms RkProofs.LeaseSplit.observed_clear
#print axioms RkProofs.LeaseSplit.delayed_sample
#print axioms LeaseReentry.refused
#print axioms LeaseRecordSpin.visible_unique
#print axioms LeaseSpin.agreement
#print axioms LeaseSpin.refusal
#print axioms FormLang.Sys.Tso.Spin.split_cas_two_winners
#print axioms FormLang.Sys.Tso.Spin.early_unlock_stale
#print axioms LeaseTso.sample
#print axioms RootDrain.reassigned
#print axioms LeaseMigration.delayed_after_moves
#print axioms LeaseMigration.returned_after_moves
#print axioms LeaseMigration.selected_owner
#print axioms LeaseMigration.parked_wake
#print axioms LeaseMigration.retire_once
#print axioms LeaseMigration.reachable_retire
#print axioms FormLang.Experiments.LeaseHandback.nativeDecision
#print axioms FormLang.Experiments.LeaseHandback.decoded
LEAN
)
grep -Fx "'RkProofs.LeaseCycle.guardedDeposit' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/ \&\& s.slot.isNone then/ then/' RkProofs/LeaseCycle.lean | lake env lean --stdin 2>&1); then
    echo 'admission over occupied SLOT survived' >&2
    exit 1
fi
grep -q 'case admit.isTrue' <<<"$out" || { echo "$out"; exit 1; }
echo 'Lease cycle rejected reissue over pending handback'
grep -Fx "'RkProofs.LeaseSplit.beforeDeposit' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'RkProofs.LeaseSplit.pendingPid' does not depend on any axioms" <<<"$audit"
if out=$(sed 's/decide (c.phase = .publishing ∨ c.phase = .running)/pidLive c.phase/' RkProofs/LeaseSplit.lean | lake env lean --stdin 2>&1); then
    echo 'PID-only linearization survived' >&2
    exit 1
fi
grep -q 'case deposit' <<<"$out" || { echo "$out"; exit 1; }
echo 'Lease split rejected PID-only linearization'
grep -Fx "'RkProofs.LeaseSplit.delayed_sample' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for name in window_balance window_settled all_settled observed_clear; do
    grep -Fx "'RkProofs.LeaseSplit.$name' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
done
for name in three_changes tight starved; do
    grep -Fx "'RkProofs.LeaseSplit.$name' depends on axioms: [propext]" <<<"$audit"
done
while IFS='|' read -r edit signature; do
    if out=$(sed "$edit" RkProofs/LeaseSplit.lean | lake env lean --stdin 2>&1); then
        echo "lease window mutant survived: $edit" >&2; exit 1
    fi
    grep -Fq "$signature" <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "Lease window rejected $edit"
done <<'WINDOW'
s/last + 3 \* B + lag/last + 3 * B/|omega could not prove the goal
s/last + 3 \* B + lag/3 * B + lag/|omega could not prove the goal
s/poll i ≤ r + lag/poll i ≤ r + lag + 1/|omega could not prove the goal
s/then 0 else 1/then 1 else 1/|Type mismatch: After simplification
s/\.clearing => 2/.clearing => 1/|omega could not prove the goal
s/n ≤ 3/n ≤ 2/|omega could not prove the goal
s/j ≤ k + B/j ≤ k + B + 1/|omega could not prove the goal
s/(3 \* B)/(2 * B)/|error: unsolved goals
s/held (s 2).phase = true/held (s 2).phase = false/|Application type mismatch
WINDOW
if out=$(sed 's/expectFree : r e = 0/expectFree : r e = 1/g' RkProofs/LeaseReentry.lean | lake env lean --stdin 2>&1); then
    echo 'nested acquisition of busy lock survived' >&2
    exit 1
fi
grep -q 'case nil' <<<"$out" || { echo "$out"; exit 1; }
echo 'Form rejected nested CAS expecting a busy lock'
for theorem in LeaseRecordSpin.visible_unique LeaseReentry.refused LeaseSpin.agreement LeaseSpin.refusal FormLang.Sys.Tso.Spin.split_cas_two_winners FormLang.Sys.Tso.Spin.early_unlock_stale; do
    case "$theorem" in
        LeaseRecordSpin.*|LeaseReentry.*|LeaseSpin.*) axioms='[propext, Classical.choice, Quot.sound]' ;;
        *) axioms='[propext, Quot.sound]' ;;
    esac
    grep -Fx "'$theorem' depends on axioms: $axioms" <<<"$audit"
done
for rewrite in 's/q = .held ∧ v = s.value/q = .held ∧ v = v/' 's/load s i = load f i/s.hw.mem Y = load f i/'; do
    if out=$(sed "$rewrite" RkProofs/LeaseSpin.lean | lake env lean --stdin 2>&1); then
        echo "spinlock mutation survived: $rewrite" >&2
        exit 1
    fi
    grep -iq 'type mismatch' <<<"$out" || { echo "$out"; exit 1; }
    echo "SLOT spinlock rejected: $rewrite"
done
grep -Fx "'RkProofs.LeaseSlot.first_success_until_take' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/| some old => (false, some old)/| some old => (false, some image)/' RkProofs/LeaseSlot.lean | lake env lean --stdin 2>&1); then
    echo 'silent SLOT overwrite survived' >&2
    exit 1
fi
grep -iq 'type mismatch' <<<"$out" || { echo "$out"; exit 1; }
echo 'SLOT rejected silent overwrite'
grep -Fx "'LeaseTso.sample' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'LeaseTso.Remote.delayedTake' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/\[(w.slot,w.value)\]/[(w.held,0),(w.slot,w.value)]/g' RkProofs/LeaseRemote.lean | lake env lean --stdin 2>&1); then
    echo 'premature HELD clear survived' >&2
    exit 1
fi
grep -q 'case nil' <<<"$out" || { echo "$out"; exit 1; }
echo 'TSO rejected premature HELD clear'
for rewrite in 's/y ≠ x →/True →/' 's/m x = n x →/True →/'; do
    if out=$(sed "$rewrite" RkProofs/LeaseTso.lean | lake env lean --stdin 2>&1); then
        echo "TSO overwrite survived: $rewrite" >&2
        exit 1
    fi
    grep -q 'unsolved goals' <<<"$out" || { echo "$out"; exit 1; }
    echo "TSO rejected overwrite: $rewrite"
done
grep -Fx "'RootDrain.reassigned' depends on axioms: [propext, Quot.sound]" <<<"$audit" || { echo "$audit"; exit 1; }
if out=$(sed 's/decide (result assignment = 1)/true/' RkProofs/LeaseLifetime.lean | lake env lean --stdin 2>&1); then
    echo 'assignment bypass survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out"; exit 1; }
echo 'Form handback: rejected assignment bypass'
grep -Fx "'LeaseMigration.delayed_after_moves' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'LeaseMigration.returned_after_moves' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'LeaseMigration.selected_owner' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/r.1 == cpu/r.1 == r.1/' RkProofs/FormMigration.lean | lake env lean --stdin 2>&1); then
    echo 'wrong CPU selection survived' >&2
    exit 1
fi
grep -Fq 'record.fst = (cpu, life.regs 4).fst' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form migration: rejected CPU-blind restore'
grep -Fx "'LeaseMigration.parked_wake' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/if key == owner then false/if key == owner then true/' RkProofs/FormMigration.lean | lake env lean --stdin 2>&1); then
    echo 'parked handback left owner asleep' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out"; exit 1; }
echo 'Form migration: rejected sleeping owner after handback'
grep -Fx "'LeaseMigration.retire_once' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/pre ++ last :: rest.reverse/pre ++ rest.reverse/' RkProofs/FormMigration.lean | lake env lean --stdin 2>&1); then
    echo 'lost final lease survived' >&2
    exit 1
fi
grep -Fq '(rest.reverse ++ [last]).Perm rest.reverse' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form migration: rejected lost final lease'
grep -Fx "'LeaseMigration.reachable_retire' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/r.2 ≠ tid/True/' RkProofs/FormMigration.lean | lake env lean --stdin 2>&1); then
    echo 'duplicate thread admission survived' >&2
    exit 1
fi
grep -Fq 'r.snd ≠ (cpu, tid).snd' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form migration: rejected duplicate thread admission'
if out=$(sed 's/r.1 ≠ cpu ∧ r.2 ≠ tid/r.1 ≠ cpu/' RkProofs/LeaseRecordSpin.lean | lake env lean --stdin 2>&1); then
    echo 'TSO edit with duplicate thread survived' >&2
    exit 1
fi
grep -Fq 'Reachable.lend current guard' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form TSO: rejected non-serializable lease insertion'
grep -Fx "'FormLang.Experiments.LeaseRecall.nativeRecall' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/sub one leased/sub one shared/' RkProofs/FormRecall.lean | lake env lean --stdin 2>&1); then
    echo 'private recall ignored lease count' >&2
    exit 1
fi
grep -Eiq 'not (a )?definitional|type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form recall: rejected missing leased count'
for theorem in nativeDecision decoded; do
  grep -Fx "'FormLang.Experiments.LeaseHandback.$theorem' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
done
if out=$(sed 's/u.r 0 = result s ∧/u.r 10 = result s ∧/' RkProofs/HandbackNative.lean | lake env lean --stdin 2>&1); then
    echo 'return via scratch register survived' >&2
    exit 1
fi
grep -iq 'type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form handback: rejected return via scratch register'
if out=$(sed 's/requireEq nonzero active reply/requireEq nonzero reply reply/' RkProofs/FormHandback.lean | lake env lean --stdin 2>&1); then
    echo 'Form handback bypass survived' >&2
    exit 1
fi
grep -Eq 'Not a definitional equality|not definitionally equal|omega could not prove' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form handback: rejected active epoch bypass'
# Native SysV differential on Linux. Never installed as a scheduler entry point.
if [[ $(uname -sm) == 'Linux x86_64' ]]; then
  d=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/handback.XXXXXXXX")
  trap 'rm -rf "$d"' EXIT
  lake env lean --run EmitHandback.lean "$d/guard.bin"
  python3 ../../scripts/check-form-handback.py "$d/guard.bin"
  cd "$d"
  printf '.text\n.global guard\nguard:\n.incbin "guard.bin"\n' > guard.S
  cc -O2 -Wl,-z,noexecstack guard.S -x c -o check - <<'C'
#include <stdint.h>
#include <stdio.h>
typedef uint64_t W;
extern W guard(W,W,W,W,W,W);
int main(void) {
    W values[] = {0, 1, 2, INT64_MAX, (W)INT64_MAX+1, UINT64_MAX};
    for (unsigned i=0; i<46656; ++i) {
        W a[6]; unsigned n=i;
        for (unsigned j=0; j<6; ++j, n/=6) a[j]=values[n%6];
        W expected=a[1]!=0 && a[0]==a[1] && a[2]==a[3] && a[4]==a[5];
        if (guard(a[0],a[1],a[2],a[3],a[4],a[5])!=expected) {
            fprintf(stderr,"handback mismatch case %u\n",i); return 1;
        }
    }
    puts("Form x64 handback: 46656 boundary tuples passed");
}
C
  ./check
fi
