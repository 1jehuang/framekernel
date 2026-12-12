#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Zero denotes an unissued generation (including restored pipes). The issuer
/// advances with checked_add before returning the old value, so MAX is never
/// issued and a floor of MAX means that no more fresh pipes can be minted.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (!same_pipe && floor > 0 && floor <= input && floor <= output
        && input < u64::MAX && output < u64::MAX),
))]
#[inline]
pub(super) fn eligible(floor: u64, input: u64, output: u64, same_pipe: bool) -> bool {
    !same_pipe
        && floor != 0
        && (floor..u64::MAX).contains(&input)
        && (floor..u64::MAX).contains(&output)
}

#[cfg(kani)]
#[kani::proof]
fn prove_worker_pipe_generation_admission() {
    let (floor, input, output, same): (u64, u64, u64, bool) = kani::any();
    let accepted = eligible(floor, input, output, same);
    if same || floor == 0 || floor == u64::MAX || input < floor || output < floor {
        assert!(!accepted);
    }
    if accepted {
        assert!(input.checked_add(1).is_some() && output.checked_add(1).is_some());
        assert!(input != 0 && output != 0);
    }
    if !same
        && floor > 0
        && input >= floor
        && output >= floor
        && input < u64::MAX
        && output < u64::MAX
    {
        assert!(accepted);
    }
    kani::cover!(accepted && input == floor && output > input);
    kani::cover!(!accepted && input >= floor && output < floor && floor > 0 && !same);
}
