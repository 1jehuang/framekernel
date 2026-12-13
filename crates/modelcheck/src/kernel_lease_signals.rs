//! One live lease and its owner. Model the dock, not IRQ admission, uaccess
//! faults, or recall progress. The AP attempts a mask update then hands back;
//! owner posts and clears may land on either side of that transfer.
use crate::root_drain::{Record, edit_pending, leased_mask, record_index, take_record};
use shuttle::sync::{Arc, Mutex};
use shuttle::thread;

const POST: u64 = 1 << 9;
const CLEAR: u64 = 1 << 11;
const FAULT: u64 = 1 << 10;
const FORCED: u64 = (1 << 8) | (1 << 18);

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
struct Image {
    tid: u64,
    pending: u64,
    blocked: u64,
}
impl Record for Image {
    fn saved_tid(&self) -> u64 {
        self.tid
    }
}

struct Dock {
    leased: Vec<(usize, Image)>,
    runnable: Option<Image>,
    process: u64,
}
impl Dock {
    fn target(&mut self) -> &mut Image {
        if let Some(t) = &mut self.runnable {
            return t;
        }
        let i = record_index(&self.leased, 7, 7, 2, 42).unwrap();
        &mut self.leased[i].1
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Variant {
    Normal,
    SplitMask,
    StaleImage,
    IgnoreProcess,
    AlwaysDefer,
}

fn explore(variant: Variant, shared: bool) {
    let _serial = crate::shuttle_serial();
    shuttle::check_dfs(
        move || {
            let original = Image {
                tid: 42,
                pending: CLEAR,
                blocked: CLEAR | POST,
            };
            let peer = Image {
                tid: 43,
                pending: 0,
                blocked: 0,
            };
            let dock = Arc::new(Mutex::new(Dock {
                leased: vec![(2, original), (3, peer)],
                runnable: None,
                process: 0,
            }));
            let owner = dock.clone();
            let sender = thread::spawn(move || {
                {
                    let mut d = owner.lock().unwrap();
                    if shared {
                        d.process |= POST;
                    } else {
                        edit_pending(&mut d.target().pending, POST, true);
                    }
                }
                let mut d = owner.lock().unwrap();
                edit_pending(&mut d.target().pending, CLEAR, false);
            });
            let mut expected = original.blocked;
            if let Ok(mut d) = dock.try_lock() {
                let process = if variant == Variant::IgnoreProcess {
                    0
                } else {
                    d.process
                };
                let t = *d.target();
                let proposal = if variant == Variant::AlwaysDefer {
                    None
                } else {
                    leased_mask(t.blocked, 1, Some(POST), process, t.pending, FORCED)
                };
                if let Some(new) = proposal {
                    if variant == Variant::SplitMask {
                        drop(d);
                        d = dock.lock().unwrap();
                    }
                    // Check against current words at commit, never the snapshots.
                    let pending = d.process | d.target().pending;
                    assert_eq!(pending & !new, 0, "commit bypassed pending delivery");
                    d.target().blocked = new;
                    expected = CLEAR;
                } else {
                    assert_ne!((d.process | t.pending) & POST, 0, "spurious mask fallback");
                }
            }
            {
                let mut d = dock.lock().unwrap();
                let mut image = take_record(&mut d.leased, 7, 7, 2, 42).unwrap();
                if variant == Variant::StaleImage {
                    image.pending = original.pending;
                }
                edit_pending(&mut image.pending, FAULT, true);
                d.runnable = Some(image);
            }
            sender.join().unwrap();
            let d = dock.lock().unwrap();
            assert_eq!(d.leased, [(3, peer)]);
            assert_eq!(d.process, if shared { POST } else { 0 });
            let t = d.runnable.unwrap();
            assert_eq!((t.tid, t.blocked), (42, expected));
            assert_eq!(
                t.pending,
                FAULT | if shared { 0 } else { POST },
                "lost signal edit"
            );
        },
        None,
    );
}

#[test]
fn handback_and_pending_sources() {
    explore(Variant::Normal, false);
    explore(Variant::Normal, true);
}
#[test]
#[should_panic(expected = "commit bypassed pending delivery")]
fn mutant_unlock_before_commit() {
    explore(Variant::SplitMask, false);
}
#[test]
#[should_panic(expected = "commit bypassed pending delivery")]
fn mutant_ignore_process_pending() {
    explore(Variant::IgnoreProcess, true);
}
#[test]
#[should_panic(expected = "lost signal edit")]
fn mutant_return_initial_pending() {
    explore(Variant::StaleImage, false);
}
#[test]
#[should_panic(expected = "spurious mask fallback")]
fn mutant_always_defer() {
    explore(Variant::AlwaysDefer, false);
}
