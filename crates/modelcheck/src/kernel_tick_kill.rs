//! One reached SIGKILL racing a slice check and subsequent switch_out.
//! Model SCHED serialization, one running PID and a peer mark. Assume a
//! successful later tick, immediate parked retirement and no PID reuse.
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
