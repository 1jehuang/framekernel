//! Preallocated ordinary retirement slots. Not yet used by VFS rollback.
//! The caller supplies exclusive access (use try-lock for nonwaiting admission).
//! Worker progress, physical allocation charges and teardown slots are separate.

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    UnknownTenant,
    Again,
}

/// Fixed FIFO of cursor owners. Tenant indices must not be recycled while charged.
pub struct ReclaimQueue<T, const TENANTS: usize, const SLOTS: usize> {
    slots: [Option<(usize, T)>; SLOTS],
    limits: [usize; TENANTS],
    occupied: [usize; TENANTS],
    head: usize,
    len: usize,
}

/// Exclusive access pins the free tail until publication. Dropping this permit
/// cancels without changing accounting or publishing anything.
pub struct Permit<'a, T, const N: usize, const S: usize> {
    queue: &'a mut ReclaimQueue<T, N, S>,
    tenant: usize,
    tail: usize,
}

impl<T, const N: usize, const S: usize> ReclaimQueue<T, N, S> {
    pub fn new(limits: [usize; N]) -> Self {
        Self {
            slots: core::array::from_fn(|_| None),
            limits,
            occupied: [0; N],
            head: 0,
            len: 0,
        }
    }

    pub fn try_reserve(&mut self, tenant: usize) -> Result<Permit<'_, T, N, S>, Reject> {
        let limit = self.limits.get(tenant).ok_or(Reject::UnknownTenant)?;
        if self.len == S || self.occupied[tenant] >= *limit {
            return Err(Reject::Again);
        }
        let suffix = S - self.head;
        let tail = if self.len < suffix {
            self.head + self.len
        } else {
            self.len - suffix
        };
        Ok(Permit {
            queue: self,
            tenant,
            tail,
        })
    }

    pub fn occupancy(&self, tenant: usize) -> Option<usize> {
        self.occupied.get(tenant).copied()
    }

    /// A partially processed cursor continues occupying both slots.
    pub fn front_mut(&mut self) -> Option<(usize, &mut T)> {
        self.slots
            .get_mut(self.head)?
            .as_mut()
            .map(|(tenant, cursor)| (*tenant, cursor))
    }

    /// Worker calls after completing a cursor. Transfer its ownership out, so
    /// any final destructor runs in the caller's chosen context.
    pub fn pop_finished(&mut self) -> Option<(usize, T)> {
        let entry = self.slots.get_mut(self.head)?.take()?;
        self.occupied[entry.0] -= 1;
        self.len -= 1;
        self.head = if self.head + 1 == S { 0 } else { self.head + 1 };
        Some(entry)
    }
}

impl<T, const N: usize, const S: usize> Permit<'_, T, N, S> {
    pub fn publish(self, cursor: T) {
        self.queue.slots[self.tail] = Some((self.tenant, cursor));
        self.queue.occupied[self.tenant] += 1;
        self.queue.len += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::VecDeque, rc::Rc};

    #[test]
    fn exhaustive_traces() {
        // Enumerate publish(0/1), cancel(0/1), and pop through capacity,
        // repeated rejection, drain, and ring wrap. Unique tags detect loss.
        for mut trace in 0..5usize.pow(7) {
            let mut q = ReclaimQueue::<_, 2, 2>::new([1, 2]);
            let mut model = VecDeque::new();
            let owner = Rc::new(());
            for tag in 0..7 {
                let op = trace % 5;
                trace /= 5;
                if op == 4 {
                    let actual = q.pop_finished().map(|(t, (id, _))| (t, id));
                    assert_eq!(actual, model.pop_front());
                } else {
                    let t = op % 2;
                    let admit = model.len() < 2
                        && model.iter().filter(|(tenant, _)| *tenant == t).count() < [1, 2][t];
                    match q.try_reserve(t) {
                        Ok(slot) => {
                            assert!(admit);
                            if op < 2 {
                                slot.publish((tag, owner.clone()));
                                model.push_back((t, tag));
                            }
                        }
                        Err(error) => {
                            assert!(!admit);
                            assert_eq!(error, Reject::Again);
                        }
                    }
                }
                for t in 0..2 {
                    assert_eq!(
                        q.occupancy(t),
                        Some(model.iter().filter(|(tenant, _)| *tenant == t).count())
                    );
                }
                assert_eq!(
                    q.front_mut().map(|(t, (id, _))| (t, *id)),
                    model.front().copied()
                );
                assert_eq!(Rc::strong_count(&owner), 1 + model.len());
            }
            drop(q);
            assert_eq!(Rc::strong_count(&owner), 1);
        }
    }

    #[test]
    fn zero_capacity_and_unknown_tenant() {
        let mut q = ReclaimQueue::<(), 1, 0>::new([1]);
        assert_eq!(q.try_reserve(0).err(), Some(Reject::Again));
        assert_eq!(q.try_reserve(1).err(), Some(Reject::UnknownTenant));
        assert_eq!(q.front_mut(), None);
        assert_eq!(q.pop_finished(), None);
    }
}
