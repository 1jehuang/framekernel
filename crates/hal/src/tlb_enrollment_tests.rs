//! One enrolling CPU at the old scan boundary, one PTE removal and one walk.
//! Under SC, merge the three enrollment steps, the three scanner steps, and
//! the walk. A selected remote flush completes at the scan (ack assumed).


#[derive(Clone, Copy, Debug)]
enum Event {
    Extend,
    Online,
    Flush,
    Clear,
    ReadBound,
    Select,
    Walk,
}

#[test]
#[should_panic(expected = "CPU outside shootdown coverage")]
fn unrepresentable_cpu_cannot_check_in() {
    super::register_cpu(super::MAX_CPUS, 0);
}

#[test]
fn skipped_joiner_cannot_retain_prechange_translation() {
    use Event::*;
    impl crate::tlb_ack::Enrollment for std::vec::Vec<Event> {
        fn extend_scan(&mut self, index: usize) {
            assert_eq!(index, 1);
            self.push(Extend);
        }
        fn mark_online(&mut self, index: usize) {
            assert_eq!(index, 1);
            self.push(Online);
        }
        fn flush_joiner(&mut self, index: usize) {
            assert_eq!(index, 1);
            self.push(Flush);
        }
    }
    let mut join = std::vec::Vec::new();
    crate::tlb_ack::enroll(&mut join, 1);
    assert_eq!(join.len(), 3);
    let mut outcomes = [0; 3]; // outside bound, offline, targeted
    for mask in 0u8..128 {
        if mask.count_ones() != 3 {
            continue;
        }
        for walk in 0..7 {
            if mask & (1 << walk) != 0 {
                continue;
            }
            let mut enrollment = join.iter().copied();
            let mut scan = [Clear, ReadBound, Select].into_iter();
            let (mut extended, mut included, mut online) = (false, false, false);
            let (mut present, mut stale) = (true, true);
            for step in 0..7 {
                let event = if step == walk {
                    Walk
                } else if mask & (1 << step) != 0 {
                    enrollment.next().unwrap()
                } else {
                    scan.next().unwrap()
                };
                match event {
                    Extend => extended = true,
                    Online => online = true,
                    Flush => stale = false,
                    Clear => present = false,
                    ReadBound => included = extended,
                    Select if !included => outcomes[0] += 1,
                    Select if !online => outcomes[1] += 1,
                    Select => {
                        outcomes[2] += 1;
                        stale = false;
                    }
                    Walk => stale |= present,
                }
            }
            assert!(
                !stale,
                "enrollment left a stale translation: {mask:07b}, walk={walk}"
            );
        }
    }
    assert_eq!(outcomes.iter().sum::<usize>(), 140);
    assert!(outcomes.iter().all(|&n| n > 0));
}

#[test]
fn pinned_failure_cancels_a_concurrent_recovery() {
    use super::{AtomicU8, Recovery};
    use crate::paging::fork_plan::recovered_for_copy;
    let flag = Recovery(AtomicU8::new(Recovery::CLEAN));
    assert!(!flag.begin_flush_recovery());
    flag.record_flush_failure();
    assert!(flag.begin_flush_recovery());
    assert!(flag.flush_tainted());
    flag.record_flush_failure(); // Wait::GiveUp on a peer while this CPU holds LOCK
    flag.commit_flush_recovery();
    assert!(!recovered_for_copy(true, flag.flush_tainted()));
    assert!(flag.begin_flush_recovery());
    flag.commit_flush_recovery();
    assert!(!recovered_for_copy(false, flag.flush_tainted()));
    assert!(recovered_for_copy(true, flag.flush_tainted()));
}
