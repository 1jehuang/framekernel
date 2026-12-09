//! One enrolling CPU, one PTE clear followed by a scan, and one page walk.
//! Enumerate all 30 SC merges. A targeted, acknowledged remote flush is
//! modeled as completing at the scan. The local hardware flush is assumed.
use core::cell::Cell;

#[test]
fn skipped_joiner_cannot_retain_prechange_translation() {
    let order = Cell::new(0u8);
    let mut schedules = 0;
    let mut skipped = 0;
    // Determine the joining CPU's order from the production helper.
    super::publish_then_flush(
        || {
            order.set(order.get() * 10 + 1);
        },
        || {
            order.set(order.get() * 10 + 2);
        },
    );
    let publish_first = match order.get() {
        12 => true,
        21 => false,
        _ => panic!("missing enrollment step"),
    };
    for join1 in 0..5 {
        for join2 in join1 + 1..5 {
            for walk in 0..5 {
                if walk == join1 || walk == join2 {
                    continue;
                }
                let (mut online, mut present, mut stale) = (false, true, true);
                for t in 0..5 {
                    if t == join1 || t == join2 {
                        if (t == join1) == publish_first {
                            online = true;
                        } else {
                            stale = false;
                        }
                    } else if t == walk {
                        stale |= present;
                    } else if present {
                        present = false;
                    } else if online {
                        stale = false;
                    } else {
                        skipped += 1;
                    }
                }
                assert!(
                    !stale,
                    "enrollment left a stale translation: {join1},{join2},{walk}"
                );
                schedules += 1;
            }
        }
    }
    assert_eq!(schedules, 30);
    assert!(skipped > 0 && skipped < schedules);
}
