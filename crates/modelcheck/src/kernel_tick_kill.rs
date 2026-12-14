//! One reached SIGKILL racing a slice check and subsequent switch_out.
//! Model SCHED serialization, one running PID and a peer mark. Assume a
//! successful later tick, immediate parked retirement and no PID reuse
// during the slice check. The separate exit model permits reuse after join.
use crate::root_drain::{preemptible, take_tick_kill};
use shuttle::sync::{Arc, Mutex};
use shuttle::thread;

#[derive(Clone, Copy, PartialEq)]
enum Place {
    Running,
    Parked,
    Retired,
}

struct State {
    place: Place,
    marks: [Option<i64>; 2],
}

fn explore(recheck: bool, send: bool) {
    let _guard = crate::shuttle_serial();
    shuttle::check_dfs(
        move || {
            let shared = Arc::new(Mutex::new(State {
                place: Place::Running,
                marks: [Some(42), None],
            }));
            let remote = shared.clone();
            let sender = thread::spawn(move || {
                if send {
                    let mut s = remote.lock().unwrap();
                    match s.place {
                        Place::Running => s.marks[1] = Some(7),
                        Place::Parked => s.place = Place::Retired,
                        Place::Retired => unreachable!(),
                    }
                }
            });
            let switch = {
                let mut s = shared.lock().unwrap();
                if take_tick_kill(&mut s.marks[1], Some(7)) {
                    s.place = Place::Retired;
                    false
                } else {
                    true
                }
            };
            if switch {
                let mut s = shared.lock().unwrap();
                if !recheck || preemptible(&s.marks, 1, 7) {
                    s.place = Place::Parked;
                }
            }
            sender.join().unwrap();
            let mut s = shared.lock().unwrap();
            if s.place == Place::Running && take_tick_kill(&mut s.marks[1], Some(7)) {
                s.place = Place::Retired;
            }
            assert!(s.marks[0] == Some(42));
            if send {
                assert!(
                    s.place == Place::Retired && s.marks[1].is_none(),
                    "stranded kill"
                );
            } else {
                assert!(s.place == Place::Parked, "unmarked switch suppressed");
            }
        },
        None,
    );
}

#[test]
fn kill_across_slice_check() {
    explore(true, false);
    explore(true, true);
}

#[test]
#[should_panic(expected = "stranded kill")]
fn mutant_no_preempt_recheck() {
    explore(false, true);
}

// A reached kill and terminal exit serialize under SCHED. Reuse the PID
// only after the sender joins, so no new kill can target the successor.
fn explore_exit(cleanup: bool) {
    let _guard = crate::shuttle_serial();
    shuttle::check_dfs(
        move || {
            let shared = Arc::new(Mutex::new(State {
                place: Place::Running,
                marks: [Some(42), None],
            }));
            let remote = shared.clone();
            let sender = thread::spawn(move || {
                let mut s = remote.lock().unwrap();
                if s.place == Place::Running {
                    s.marks[1] = Some(7);
                }
            });
            {
                let mut s = shared.lock().unwrap();
                if cleanup {
                    take_tick_kill(&mut s.marks[1], Some(7));
                }
                s.place = Place::Retired;
            }
            sender.join().unwrap();
            let mut s = shared.lock().unwrap();
            assert_eq!(s.marks[0], Some(42));
            assert!(!take_tick_kill(&mut s.marks[1], Some(7)), "stale kill");
        },
        None,
    );
}

#[test]
fn exit_before_pid_reuse() {
    explore_exit(true);
}

#[test]
#[should_panic(expected = "stale kill")]
fn mutant_exit_leaves_mark() {
    explore_exit(false);
}
