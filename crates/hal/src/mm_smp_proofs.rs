//! SMP proof of the frame allocator lock under x86-TSO (P0.2 on SMP).
//!
//! `FRAME_ALLOC` is a `SpinLock<FrameAllocator>`: acquire is a
//! `compare_exchange_weak(false, true, Acquire, ..)` (x86 `lock cmpxchg`, a
//! full fence: the issuing CPU's store buffer drains and the RMW is atomic on
//! memory) and release is `store(false, Release)` (a plain buffered `mov`).
//! The allocator state itself is ordinary memory touched only inside the
//! critical section, modelled here as a 2-frame free bitmap.
//!
//! The TSO core (per-CPU FIFO store buffers with forwarding, nondeterministic
//! drains before every memory event) is copied from koala's `tlb::tso_proofs`
//! by agreement (tlb.rs is not touched).
//!
//! Proved for N=2 CPUs, SB=3, every interleaving of an alloc critical section
//! and a free critical section per CPU:
//! - mutual exclusion: never two CPUs between acquire and release;
//! - no double issue: a frame is never held by both CPUs, and the bitmap
//!   never marks a held frame free (every critical-section store is visible
//!   to the next acquirer: FIFO buffers + the draining locked RMW);
//! - `SpinLockGuard::unlocked`: a caller that re-reads allocator state after
//!   reacquiring stays safe while the other CPU runs whole critical sections
//!   in the window.
//! Non-vacuity mutants (must FAIL): a non-atomic "load, then store" acquire;
//! a choice cached across `unlocked()` and used without re-validation.

const N: usize = 2;
const SB: usize = 3;
const LOCK: u8 = 0;
const BM: u8 = 1;
const LOCS: usize = 2;
/// Alloc + free sections for both CPUs take 14 steps, `unlocked()` adds 3.
const STEPS: usize = 18;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pc {
    Acquire,
    /// Mutant only: the lock word was read 0, the store is still to come.
    AcquireStore,
    Pick,
    /// `unlocked()`: release, the window, reacquire.
    UnlockRelease,
    UnlockReacquire,
    UnlockReacquireStore,
    Take,
    Release,
    Free,
    Done,
}

struct Tso {
    mem: [u8; LOCS],
    sb: [[(u8, u8); SB]; N],
    sb_len: [usize; N],
}

impl Tso {
    fn drain_one(&mut self, c: usize) {
        if self.sb_len[c] == 0 {
            return;
        }
        let (l, v) = self.sb[c][0];
        self.mem[l as usize] = v;
        // Unrolled FIFO shift (SB == 3) keeps CBMC's unwinding small.
        self.sb[c][0] = self.sb[c][1];
        self.sb[c][1] = self.sb[c][2];
        self.sb_len[c] -= 1;
    }
    fn drain_all(&mut self, c: usize) {
        self.drain_one(c);
        self.drain_one(c);
        self.drain_one(c);
    }
    fn store(&mut self, c: usize, l: u8, v: u8) {
        if self.sb_len[c] == SB {
            self.drain_one(c);
        }
        self.sb[c][self.sb_len[c]] = (l, v);
        self.sb_len[c] += 1;
    }
    fn load(&self, c: usize, l: u8) -> u8 {
        let n = self.sb_len[c];
        if n > 2 && self.sb[c][2].0 == l {
            return self.sb[c][2].1;
        }
        if n > 1 && self.sb[c][1].0 == l {
            return self.sb[c][1].1;
        }
        if n > 0 && self.sb[c][0].0 == l {
            return self.sb[c][0].1;
        }
        self.mem[l as usize]
    }
    /// `lock cmpxchg`: full fence, then an atomic RMW on memory.
    fn cmpxchg(&mut self, c: usize, l: u8, old: u8, new: u8) -> bool {
        self.drain_all(c);
        if self.mem[l as usize] == old {
            self.mem[l as usize] = new;
            true
        } else {
            false
        }
    }
    /// Some buffered stores drain before the next memory event.
    fn env(&mut self) {
        if kani::any() {
            self.drain_one(kani::any::<bool>() as usize);
        }
        if kani::any() {
            self.drain_one(kani::any::<bool>() as usize);
        }
    }
}

#[derive(Clone, Copy)]
struct Mode {
    /// Mutant: acquire is a plain load then a separate store.
    racy_acquire: bool,
    /// CPU 0's alloc goes through `unlocked()` between pick and take.
    use_unlocked: bool,
    /// Re-validate the cached pick after reacquiring (the correct caller).
    revalidate: bool,
}

struct Sys {
    m: Tso,
    pc: [Pc; N],
    holds_lock: [bool; N],
    /// Frame bit picked (cached) and frame bit held (issued) per CPU.
    pick: [u8; N],
    held: [u8; N],
    freed: [bool; N],
    /// Where `Acquire` continues once the lock is taken.
    after_acquire: [Pc; N],
}

fn lowest(v: u8) -> u8 {
    v & v.wrapping_neg() & 0b11
}

impl Sys {
    fn acquire(&mut self, c: usize, mode: Mode, next: Pc, store_pc: Pc) {
        if mode.racy_acquire {
            if self.m.load(c, LOCK) == 0 {
                self.pc[c] = store_pc;
            }
        } else if self.m.cmpxchg(c, LOCK, 0, 1) {
            self.holds_lock[c] = true;
            self.pc[c] = next;
        }
    }
    fn step(&mut self, c: usize, mode: Mode) {
        let other = 1 - c;
        match self.pc[c] {
            Pc::Acquire => {
                let next = self.after_acquire[c];
                self.acquire(c, mode, next, Pc::AcquireStore)
            }
            Pc::AcquireStore | Pc::UnlockReacquireStore => {
                self.m.store(c, LOCK, 1);
                self.holds_lock[c] = true;
                self.pc[c] = if self.pc[c] == Pc::AcquireStore {
                    self.after_acquire[c]
                } else {
                    Pc::Take
                };
            }
            Pc::Pick => {
                let v = self.m.load(c, BM);
                self.pick[c] = lowest(v);
                self.pc[c] = if c == 0 && mode.use_unlocked {
                    Pc::UnlockRelease
                } else {
                    Pc::Take
                };
            }
            Pc::UnlockRelease => {
                self.m.store(c, LOCK, 0);
                self.holds_lock[c] = false;
                self.pc[c] = Pc::UnlockReacquire;
            }
            Pc::UnlockReacquire => self.acquire(c, mode, Pc::Take, Pc::UnlockReacquireStore),
            Pc::Take => {
                let v = self.m.load(c, BM);
                let mut b = self.pick[c];
                if mode.revalidate && v & b == 0 {
                    b = lowest(v);
                }
                if b != 0 {
                    self.m.store(c, BM, v & !b);
                    self.held[c] = b;
                    assert!(self.held[other] & b == 0, "frame issued to two CPUs");
                }
                self.pc[c] = Pc::Release;
                self.after_acquire[c] = Pc::Free;
            }
            Pc::Release => {
                self.m.store(c, LOCK, 0);
                self.holds_lock[c] = false;
                // After the alloc section go free; after the free section stop.
                self.pc[c] = if self.freed[c] { Pc::Done } else { Pc::Acquire };
            }
            Pc::Free => {
                let v = self.m.load(c, BM);
                self.m.store(c, BM, v | self.held[c]);
                self.held[c] = 0;
                self.freed[c] = true;
                self.pc[c] = Pc::Release;
            }
            Pc::Done => {}
        }
    }
    fn check(&self) {
        assert!(
            !(self.holds_lock[0] && self.holds_lock[1]),
            "two CPUs inside the allocator lock"
        );
        // A held frame is never visible as free to a lock holder.
        let held = self.held[0] | self.held[1];
        if self.holds_lock[0] {
            assert!(self.m.load(0, BM) & held == 0, "held frame visible as free");
        }
        if self.holds_lock[1] {
            assert!(self.m.load(1, BM) & held == 0, "held frame visible as free");
        }
    }
}

fn run(mode: Mode) -> bool {
    let mut s = Sys {
        m: Tso {
            mem: [0, 0b11],
            sb: [[(0, 0); SB]; N],
            sb_len: [0; N],
        },
        pc: [Pc::Acquire; N],
        holds_lock: [false; N],
        pick: [0; N],
        held: [0; N],
        freed: [false; N],
        after_acquire: [Pc::Pick; N],
    };
    let mut i = 0;
    while i < STEPS {
        s.m.env();
        let c = kani::any::<bool>() as usize;
        s.step(c, mode);
        s.check();
        i += 1;
    }
    s.pc[0] == Pc::Done && s.pc[1] == Pc::Done
}

#[kani::proof]
#[kani::unwind(19)]
fn frame_alloc_lock_tso_mutex_and_no_double_issue() {
    let done = run(Mode {
        racy_acquire: false,
        use_unlocked: false,
        revalidate: false,
    });
    kani::cover!(done, "both CPUs completed alloc and free");
}

#[kani::proof]
#[kani::unwind(19)]
fn frame_alloc_lock_tso_unlocked_with_revalidation() {
    let done = run(Mode {
        racy_acquire: false,
        use_unlocked: true,
        revalidate: true,
    });
    kani::cover!(done, "both CPUs completed with an unlocked() window");
}

#[kani::proof]
#[kani::unwind(19)]
#[kani::should_panic]
fn mutant_racy_acquire_fails() {
    run(Mode {
        racy_acquire: true,
        use_unlocked: false,
        revalidate: false,
    });
}

#[kani::proof]
#[kani::unwind(19)]
#[kani::should_panic]
fn mutant_unlocked_stale_pick_fails() {
    run(Mode {
        racy_acquire: false,
        use_unlocked: true,
        revalidate: false,
    });
}
