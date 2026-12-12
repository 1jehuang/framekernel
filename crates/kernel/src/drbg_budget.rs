//! One unit per nonempty DRBG request, independent of its byte length.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Returns (reseed before generation, budget to commit only on success).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_none() <==> len > 256 || remaining > 1_048_576,
        remaining <= 1_048_576 && len == 0 ==> r == Some((false, remaining)),
        match r {
            None => true,
            Some((reseed, after)) => {
                &&& reseed == (len > 0 && remaining == 0)
                &&& after <= 1_048_576
                &&& after + (if len == 0 { 0int } else { 1int }) == (if reseed { 1_048_576int } else { remaining as int })
            },
        },
))]
pub(crate) fn plan(remaining: u32, len: usize) -> Option<(bool, u32)> {
    if len > 256 || remaining > 1_048_576 {
        return None;
    }
    if len == 0 {
        return Some((false, remaining));
    }
    let reseed = remaining == 0;
    let available = if reseed { 1_048_576 } else { remaining };
    Some((reseed, available - 1))
}

#[cfg(test)]
mod tests {
    use super::plan;

    #[test]
    fn drbg_budget_rejects_invalid_inputs_before_narrowing() {
        assert_eq!(plan(1_048_577, 0), None);
        assert_eq!(plan(u32::MAX, 1), None);
        assert_eq!(plan(1_048_576, 257), None);
        assert_eq!(plan(0, usize::MAX), None);
    }

    #[test]
    fn drbg_budget_charges_only_the_selected_seed() {
        assert_eq!(plan(0, 0), Some((false, 0)));
        assert_eq!(plan(42, 0), Some((false, 42)));
        assert_eq!(plan(1_048_576, 256), Some((false, 1_048_575)));
        assert_eq!(plan(256, 256), Some((false, 255)));
        assert_eq!(plan(1, 256), Some((false, 0)));
        assert_eq!(plan(0, 1), Some((true, 1_048_575)));
    }
}
