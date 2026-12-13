//! Fixed schedule: CPU 0 replaces a leaf after CPU 1's usercopy walk.
//! Addresses are identifiers of fixture-owned pages, never dereferenced.
use super::{Initiator, Responder, Waiter, acquire_step, respond, shootdown};
use crate::{frame_stack, tlb_retire};

#[repr(align(4096))]
struct Page([u8; 4096]);

struct Pair {
    walked: Option<u64>,
    finish_copy: bool,
    req: u64,
    ack: u64,
    pending: bool,
}

impl Waiter for Pair {
    fn try_acquire(&mut self) -> bool {
        false
    } // CPU 0 holds the lock
    fn pinned(&self) -> bool {
        self.walked.is_some()
    }
    fn pending(&self) -> bool {
        self.pending
    }
    fn answer(&mut self) {
        respond(self, 1);
    }
}
impl Responder for Pair {
    fn read_gen(&mut self) -> u64 {
        self.req
    }
    fn flush_all(&mut self) {
        self.pending = false;
    }
    fn ack(&mut self, _: usize, generation: u64) {
        self.ack = generation;
    }
}
impl Initiator for Pair {
    fn cpus(&self) -> usize {
        2
    }
    fn self_index(&self) -> usize {
        0
    }
    fn is_target(&self, cpu: usize) -> bool {
        cpu == 1
    }
    fn local_flush(&mut self, _: u64) {}
    fn publish(&mut self, generation: u64) {
        self.req = generation;
    }
    fn send_ipi(&mut self, _: usize) {
        self.pending = true;
    }
    fn acked(&self, _: usize) -> u64 {
        self.ack
    }
    fn relax(&mut self) {
        if self.finish_copy {
            self.walked = None;
        }
        // The remote CPU takes the contended initiator path, not a real IPI.
        acquire_step(self);
    }
}

fn replace(finish_copy: bool) {
    let pages = [Page([0; 4096]), Page([0; 4096])];
    let [old, new] = pages.each_ref().map(|p| p.0.as_ptr() as u64);
    let mut leaf = old;
    let mut pair = Pair {
        walked: Some(leaf),
        finish_copy,
        req: 0,
        ack: 0,
        pending: false,
    };
    let displaced = core::mem::replace(&mut leaf, new);
    let ack = shootdown(&mut 0, &mut pair, 0x1000, 1);
    let (mut free, mut len) = ([0], 0);
    if tlb_retire::may_release(true, ack) {
        assert!(frame_stack::push(&mut free, &mut len, displaced));
    }
    let reissued = frame_stack::pop(&free, &mut len);
    if let Some(id) = reissued {
        assert_ne!(Some(id), pair.walked, "allocator reissued an in-use frame");
        assert_ne!(id, leaf);
    }
    assert_eq!(ack, finish_copy);
    assert_eq!(reissued, finish_copy.then_some(old));
}

#[test]
fn pinned_walk_prevents_reuse_on_timeout() {
    replace(false);
}

#[test]
fn completed_walk_allows_ack_and_exact_frame_reuse() {
    replace(true);
}
