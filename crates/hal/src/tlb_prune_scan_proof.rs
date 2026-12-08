use super::rootset::{self, SLOTS, Slots};

#[derive(Clone, Copy)]
struct View {
    slots: [u64; SLOTS],
    ovf: bool,
}

// One initial state, at most one write per slot, and the final overflow store.
struct Trace {
    view: [View; SLOTS + 2],
    end: usize,
    last: u64,
}

impl Trace {
    fn write(&mut self, f: impl FnOnce(&mut View)) {
        let mut next = self.view[self.end];
        f(&mut next);
        self.end += 1;
        self.view[self.end] = next;
    }
}

impl Slots for Trace {
    fn get(&self, i: usize) -> u64 {
        self.view[self.end].slots[i]
    }
    fn ovf(&self) -> bool {
        self.view[self.end].ovf
    }
    fn last(&self) -> u64 {
        self.last
    }
    fn set(&mut self, i: usize, v: u64) {
        self.write(|s| s.slots[i] = v);
    }
    fn set_ovf(&mut self, v: bool) {
        self.write(|s| s.ovf = v);
    }
    fn set_last(&mut self, _: u64) {
        unreachable!()
    }
    fn cas_free(&mut self, _: usize, _: u64) -> bool {
        unreachable!()
    }
}

// At each actual reader load, select any prefix of the owner's writes no
// earlier than the prefix seen at the previous load. This permits torn scans.
struct Reader<'a> {
    trace: &'a Trace,
    seen: core::cell::Cell<usize>,
}
impl Reader<'_> {
    fn sample(&self) -> View {
        let t: usize = kani::any();
        kani::assume(self.seen.get() <= t && t <= self.trace.end);
        self.seen.set(t);
        self.trace.view[t]
    }
}
impl Slots for Reader<'_> {
    fn get(&self, i: usize) -> u64 {
        self.sample().slots[i]
    }
    fn ovf(&self) -> bool {
        self.sample().ovf
    }
    fn last(&self) -> u64 {
        unreachable!()
    }
    fn set(&mut self, _: usize, _: u64) {
        unreachable!()
    }
    fn set_ovf(&mut self, _: bool) {
        unreachable!()
    }
    fn set_last(&mut self, _: u64) {
        unreachable!()
    }
    fn cas_free(&mut self, _: usize, _: u64) -> bool {
        unreachable!()
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn prove_prune_cannot_hide_advertised_kept_root_from_torn_scan() {
    let v = View {
        slots: kani::any(),
        ovf: kani::any(),
    };
    let (cur, last, kernel): (u64, u64, u64) = kani::any();
    let root = if kani::any() { cur } else { last };
    kani::assume(root != 0 && root != kernel);
    kani::assume(v.ovf || v.slots.contains(&root));
    let mut trace = Trace {
        view: [v; SLOTS + 2],
        end: 0,
        last,
    };
    rootset::prune(&mut trace, cur, kernel);
    let reader = Reader {
        trace: &trace,
        seen: core::cell::Cell::new(0),
    };
    assert!(rootset::holds(&reader, root));
    kani::cover!(v.ovf && !v.slots.contains(&root) && !trace.view[trace.end].ovf);
    kani::cover!(!v.ovf && reader.seen.get() > 0);
}
